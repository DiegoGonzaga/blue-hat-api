const { createHash } = require('node:crypto');

class OfxError extends Error {}

function decode(buffer) {
    if (!Buffer.isBuffer(buffer) || !buffer.length) throw new OfxError('Selecione um arquivo OFX.');
    const header = buffer.subarray(0, 1024).toString('latin1').split(/<OFX\b/i)[0];
    const charset = /^CHARSET:\s*([^\r\n]+)/im.exec(header)?.[1].trim().toUpperCase();
    const encoding = /^ENCODING:\s*([^\r\n]+)/im.exec(header)?.[1].trim().toUpperCase();
    const xmlEncoding = /<\?xml\b[^>]*\bencoding=["']([^"']+)/i.exec(header)?.[1].toUpperCase();
    const label = charset && charset !== 'NONE' ? charset : xmlEncoding || encoding || 'UTF-8';
    const legacy = ['1252', 'WINDOWS-1252', 'ISO-8859-1', '8859-1', 'USASCII', 'US-ASCII'];
    if (!legacy.includes(label) && !['UTF-8', 'UTF8', 'UNICODE'].includes(label)) {
        throw new OfxError('A codificação deste OFX não é compatível.');
    }
    try {
        return new TextDecoder(legacy.includes(label) ? 'windows-1252' : 'utf-8', { fatal: true }).decode(buffer).trim();
    } catch {
        throw new OfxError('Não foi possível ler a codificação do OFX.');
    }
}

function blocks(text, tag) {
    const openTag = new RegExp(`<${tag}\\s*>`, 'gi');
    const opening = [...text.matchAll(openTag)].length;
    const closing = [...text.matchAll(new RegExp(`</${tag}\\s*>`, 'gi'))].length;
    const values = [...text.matchAll(new RegExp(`<${tag}\\s*>([\\s\\S]*?)</${tag}\\s*>`, 'gi'))];
    if (opening !== values.length || closing !== values.length || values.some(match => match[1].search(openTag) >= 0)) {
        throw new OfxError('A estrutura do OFX está incompleta.');
    }
    return values.map(match => match[1]);
}

function field(text, tag) {
    const values = [...text.matchAll(new RegExp(`<${tag}\\s*>([^<]*)`, 'gi'))];
    if (values.length > 1) throw new OfxError(`O campo ${tag} aparece mais de uma vez no mesmo registro.`);
    return (values[0]?.[1].trim() || '').replace(/&(amp|lt|gt|quot|apos|#x[0-9a-f]{1,6}|#[0-9]{1,7});/gi, (entity, code) => {
        const named = { amp: '&', lt: '<', gt: '>', quot: '"', apos: "'" };
        const lower = code.toLowerCase();
        if (Object.hasOwn(named, lower)) return named[lower];
        const point = lower.startsWith('#x') ? parseInt(lower.slice(2), 16) : Number(lower.slice(1));
        if (point < 32 || point > 0x10ffff || (point >= 0xd800 && point <= 0xdfff)) return entity;
        return String.fromCodePoint(point);
    });
}

function postedAt(value) {
    const match = /^(\d{4})(\d{2})(\d{2})(?:(\d{2})(\d{2})(\d{2})(?:\.(\d{1,3}))?)?(?:\[([+-]?\d{1,2}(?:\.\d{1,2})?)(?::[^\]\r\n]+)?\])?$/.exec(value);
    if (!match) return null;
    const [, year, month, day, hour = '12', minute = '00', second = '00', fraction = '', zone] = match;
    // A date without a time uses noon in Brasília to preserve the statement date.
    const offset = Number(zone ?? '-3') * 60;
    const local = `${year}-${month}-${day}T${hour}:${minute}:${second}.${fraction.padEnd(3, '0')}Z`;
    const date = new Date(local);
    if (year === '0000' || !Number.isFinite(date.getTime()) || date.toISOString() !== local || Math.abs(offset) > 840) return null;
    const utc = new Date(date.getTime() - Math.round(offset) * 60000).toISOString();
    return /^\d{4}-/.test(utc) && !utc.startsWith('0000-') ? utc : null;
}

function parseOfx(buffer) {
    const text = decode(buffer);
    const start = text.search(/<OFX\s*>/i);
    if (start < 0 || !/<\/OFX\s*>$/i.test(text) || /\0|<!DOCTYPE|<!ENTITY/i.test(text)) {
        throw new OfxError('O arquivo não contém um extrato OFX válido.');
    }
    const roots = blocks(text.slice(start), 'OFX');
    const statements = roots.length === 1 ? blocks(roots[0], 'STMTRS') : [];
    if (statements.length !== 1 || /<CCSTMTRS\s*>/i.test(text)) {
        throw new OfxError('Envie um OFX com o extrato de uma única conta bancária.');
    }
    for (const status of blocks(roots[0], 'STATUS')) {
        if (field(status, 'CODE') !== '0') throw new OfxError('O OFX indica um erro na geração do extrato.');
    }
    const [statement] = statements;
    if (field(statement, 'CURDEF').toUpperCase() !== 'BRL') throw new OfxError('O extrato precisa estar em reais (BRL).');
    const accounts = blocks(statement, 'BANKACCTFROM');
    const lists = blocks(statement, 'BANKTRANLIST');
    if (accounts.length !== 1 || lists.length !== 1) throw new OfxError('O OFX não identifica uma única conta e lista de lançamentos.');
    const bank = field(accounts[0], 'BANKID').replace(/^0+(?=\d)/, '');
    const branch = field(accounts[0], 'BRANCHID');
    const account = field(accounts[0], 'ACCTID');
    if (!bank || !account) throw new OfxError('O OFX não informa o banco e a conta de origem.');
    const transactions = blocks(lists[0], 'STMTTRN');
    if (transactions.length !== blocks(roots[0], 'STMTTRN').length) throw new OfxError('Há lançamentos fora da lista do extrato.');
    if (!transactions.length) throw new OfxError('O extrato não contém lançamentos.');
    const entries = new Map();
    for (const [index, transaction] of transactions.entries()) {
        const id = field(transaction, 'FITID');
        const amount = field(transaction, 'TRNAMT').replace(/^\+/, '');
        const occurred_at = postedAt(field(transaction, 'DTPOSTED'));
        if (!id || !/^-?\d{1,12}(\.\d{1,2})?$/.test(amount) || Number(amount) === 0 || !occurred_at) {
            throw new OfxError(`O lançamento ${index + 1} possui identificador, valor ou data inválidos.`);
        }
        const memo = field(transaction, 'MEMO') || field(transaction, 'NAME') || 'Lançamento OFX';
        const description = Array.from(memo.replace(/\s+/g, ' ').trim()).slice(0, 200).join('') || 'Lançamento OFX';
        const key = createHash('sha256').update(JSON.stringify([bank, branch, account, id])).digest('hex');
        const previous = entries.get(key);
        if (previous && (previous.amount !== amount || previous.occurred_at !== occurred_at || previous.description !== description)) {
            throw new OfxError(`O lançamento ${index + 1} usa um identificador repetido com dados diferentes.`);
        }
        entries.set(key, { key, amount, occurred_at, description });
    }
    return {
        bank: bank === '341' ? 'Itaú' : `Banco ${bank}`,
        accountEnding: account.slice(-4),
        entries: [...entries.values()],
        repeated: transactions.length - entries.size
    };
}

module.exports = { parseOfx, OfxError };
