// Checks the words in this repository against the house rules in AI.md: no em or en dashes,
// straight quotes, no attribution phrases, UK spelling, and none of the stock phrases that make
// a page read as machine-written. `just prose` prints what it finds; `just test` fails on an
// error. No dependencies: it needs only Node.
//
// Characters are checked in every text file, code and comments included. The wording rules read
// prose only: Markdown outside code, the text and the described attributes of index.html, and
// the strings in js/app.js and sw.js that hold words for a person.
import { readdirSync, readFileSync, statSync } from 'node:fs';
import { basename, dirname, extname, join, relative, sep } from 'node:path';
import { fileURLToPath } from 'node:url';

export const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');

const TEXT = new Set(['.md', '.html', '.js', '.mjs', '.css', '.py', '.yml', '.yaml', '.tf', '.hcl', '.json']);
const TEXT_NAMES = new Set(['justfile']);
// data/ is the feed itself: other people's words, rebuilt by the workflow.
const SKIP_DIRS = new Set(['data', 'icons', '.git', '.terraform', 'node_modules', '.venv', '__pycache__', '_site']);
const SKIP_FILES = new Set(['.terraform.lock.hcl']);
// The page, and the scripts whose strings are words on the page.
const PAGE = 'index.html';
const COPY_FILES = new Set(['js/app.js', 'sw.js']);
// The file that states the wording rules has to name what they forbid.
const RULES_FILE = 'AI.md';

const CHARACTERS = [
    { pattern: /[\u2012\u2013\u2014\u2015]/u, message: 'dash character: use a comma, a colon, brackets or a plain hyphen' },
    { pattern: /[\u2018\u2019\u201c\u201d]/u, message: 'curly quote: use a straight quote' },
    { pattern: /\u2026/u, message: 'ellipsis character: use three full stops' },
    { pattern: /[\u00a0\u200b\u200c\u200d\ufeff]/u, message: 'non-breaking or zero-width character' },
];

const ATTRIBUTION = [
    /\bLearn says\b/i,
    /\bMicrosoft Learn (says|states)\b/i,
    /\bMicrosoft says\b/i,
    /\baccording to (Microsoft|Learn|Microsoft Learn|the docs|the documentation)\b/i,
    /\bthe (docs|documentation) (say|says|state|states)\b/i,
    /(^|[\s(])Learn: /,
];

// Words and phrases with no plain engineering meaning. A file that needs one of them to name a
// real thing (a product, a quotation) lists it in ALLOWED below.
const STOCK = [
    /\bdelv(e|es|ed|ing)\b/i,
    /\bleverag(e|es|ed|ing)\b/i,
    /\bseamless(ly)?\b/i,
    /\brobust(ly|ness)?\b/i,
    /\bcomprehensive(ly)?\b/i,
    /\bcutting[- ]edge\b/i,
    /\bgame[- ]chang(er|ers|ing)\b/i,
    /\bstate[- ]of[- ]the[- ]art\b/i,
    /\bbest[- ]in[- ]class\b/i,
    /\bworld[- ]class\b/i,
    /\bbattle[- ]tested\b/i,
    /\b(production|enterprise)[- ]grade\b/i,
    /\b(super|turbo)charg(e|es|ed|ing)\b/i,
    /\brevolutioni[sz](e|es|ed|ing)\b/i,
    /\btransformative\b/i,
    /\bholistic(ally)?\b/i,
    /\bsynerg(y|ies)\b/i,
    /\btapestry\b/i,
    /\beffortless(ly)?\b/i,
    /\bmeticulous(ly)?\b/i,
    /\bever[- ]evolving\b/i,
    /\bfast[- ]paced\b/i,
    /\b(blazing(ly)?|lightning)[- ]fast\b/i,
    /\bin today's\b/i,
    /\bit('s| is) worth noting\b/i,
    /\bit('s| is) important to note\b/i,
    /\bwhether you('re| are)\b/i,
    /\bat its core\b/i,
    /\bwhen it comes to\b/i,
    /\bplays? an? (crucial|key|vital|pivotal) role\b/i,
    /\blet's dive\b/i,
    /\bdive into\b/i,
    /\bdeep dive\b/i,
    /\blook no further\b/i,
    /\bkey takeaways?\b/i,
    /\bin conclusion\b/i,
    /\bthis (guide|document|page|cheatsheet|cheat sheet|section|article) (covers|provides|will|explains|walks|outlines|aims)\b/i,
    /\bsay goodbye\b/i,
    /\bgone are the days\b/i,
    /\bto the next level\b/i,
    /\b(harness|unlock) the (full )?(power|potential)\b/i,
    /\bhappy (coding|hunting|automating|terraforming)\b/i,
    /\bstay tuned\b/i,
];

// American spellings with a UK form. Capitalised vendor names (Security Center) are not matched
// by the lower-case rules; other vendor terms go in VENDOR_TERMS.
const AMERICAN = [
    [/\b(\w*)(organiz|authoriz|initializ|customiz|optimiz|normaliz|categoriz|prioritiz|recogniz|standardiz|summariz|synchroniz|utiliz|visualiz|centraliz|minimiz|maximiz|serializ|virtualiz|containeriz|parameteriz|sanitiz|finaliz|generaliz|specializ|localiz|emphasiz|modulariz|randomiz|formaliz|stabiliz|anonymiz|capitaliz|characteriz|familiariz|personaliz|rationaliz|weaponiz|tokeniz)(e|es|ed|ing|ation|ations|er|ers|able)\b/i, '-ise, not -ize'],
    [/\banalyz(e|es|ed|ing)\b/i, 'analyse'],
    [/\b(color|colors|colored|coloring|behavior|behaviors|behavioral|favor|favors|favored|favorite|favorites|honor|honors|labor|neighbor|neighbors|neighboring|flavor|flavors|humor|rumor|endeavor)\b/, 'UK spelling: -our'],
    [/\b(center|centers|centered|centering|fiber|fibers|theater|caliber)\b/, 'UK spelling: -re'],
    [/\b(defense|defenses|offense|offenses|pretense)\b/, 'UK spelling: -ce'],
    [/\b(catalog|catalogs|cataloged|cataloging)\b/, 'catalogue'],
    [/\b(gray|aging|aluminum|skeptical|skepticism)\b/, 'UK spelling'],
    [/\b(fulfill|fulfills|fulfillment|enroll|enrolls|enrollment|installment|skillful|willful)\b/, 'UK spelling: single or double l'],
    [/\b(canceled|canceling|labeled|labeling|modeled|modeling|traveled|traveling|signaled|signaling|leveled|leveling|fueled|totaled|channeled|tunneled|tunneling|dialed)\b/, 'UK spelling: double l'],
    [/\b(judgment|judgments|acknowledgment|acknowledgments)\b/, 'UK spelling: -dgement'],
    [/\b(practicing|practiced)\b/, 'practise is the verb'],
    [/\b(January|February|March|April|May|June|July|August|September|October|November|December) \d{1,2}, \d{4}\b/, 'date as 25 December 2026'],
];

// A vendor's own spelling of its product, feature, API or term. Matched without regard to case.
export const VENDOR_TERMS = [
    'Message Center', // Microsoft 365 Message Center, a source of this feed
    'admin center', // Microsoft 365 admin center, where a Message Center post opens
    'Security Center', // Microsoft Security Response Center and other vendor names in feed titles
    'authorization', // the HTTP header, OAuth's authorization code
    'analyzer', 'analyzers', // IAM Access Analyzer
    'organization', 'organizations', // GitHub organizations, AWS Organizations
];

// A flagged word a file has a real reason to use (a quotation, a tool's own output), as
// 'path/from/root' -> exact phrases.
export const ALLOWED = {
    'js/app.js': ['summarize Devices'], // a KQL operator, in the hunting query
};

const FENCE = /^\s*(`{3,}|~{3,})/;

/** The prose of a Markdown file as [lineNumber, text] pairs, with code, links and tags removed. */
export function markdownProse(text) {
    const lines = text.split('\n');
    const out = [];
    let fence = null;
    let frontmatter = lines[0]?.trim() === '---';
    for (let i = 0; i < lines.length; i++) {
        const raw = lines[i];
        if (frontmatter) {
            if (i > 0 && raw.trim() === '---') frontmatter = false;
            const field = /^(title|description|about)\s*:\s*(.*)$/.exec(raw);
            if (field) out.push([i + 1, field[2]]);
            continue;
        }
        const mark = FENCE.exec(raw);
        if (mark) {
            if (!fence) fence = mark[1];
            else if (mark[1][0] === fence[0] && mark[1].length >= fence.length) fence = null;
            continue;
        }
        if (fence) continue;
        const prose = raw
            .replace(/`[^`]*`/g, ' ')
            .replace(/\]\([^)]*\)/g, '] ')
            .replace(/https?:\/\/\S+/g, ' ')
            .replace(/<[^>]*>/g, ' ');
        out.push([i + 1, prose]);
    }
    return out;
}

const HTML_TOKEN = /<!--[\s\S]*?-->|<![^>]*>|<(\/?)([a-zA-Z][\w-]*)((?:"[^"]*"|'[^']*'|[^'">])*)>/g;
const HTML_ATTRIBUTE = /(?<![\w-])(title|alt|aria-label|placeholder|content)\s*=\s*(?:"([^"]*)"|'([^']*)')/gi;

/**
 * The words of an HTML page as [lineNumber, text] pairs: the text between tags, and the title,
 * alt, aria-label, placeholder and meta content attributes. Comments, scripts, styles and an
 * http-equiv policy are left out.
 */
export function htmlProse(text) {
    const out = [];
    const push = (index, value) => {
        const first = text.slice(0, index).split('\n').length;
        value.split('\n').forEach((piece, i) => {
            if (piece.trim()) out.push([first + i, piece.trim()]);
        });
    };
    const lower = text.toLowerCase();
    let last = 0;
    HTML_TOKEN.lastIndex = 0;
    for (let tag = HTML_TOKEN.exec(text); tag; tag = HTML_TOKEN.exec(text)) {
        push(last, text.slice(last, tag.index));
        last = HTML_TOKEN.lastIndex;
        const [whole, closing, rawName, attributes] = tag;
        if (!rawName || closing) continue;
        const name = rawName.toLowerCase();
        const policy = /(?<![\w-])http-equiv\s*=/i.test(attributes);
        for (const attribute of attributes.matchAll(HTML_ATTRIBUTE)) {
            if (attribute[1].toLowerCase() === 'content' && (name !== 'meta' || policy)) continue;
            const value = attribute[2] ?? attribute[3];
            const start = tag.index + whole.indexOf(attributes) + attribute.index + attribute[0].lastIndexOf(value);
            push(start, value);
        }
        if (name === 'script' || name === 'style') {
            const end = lower.indexOf(`</${name}`, last);
            last = end === -1 ? text.length : end;
            HTML_TOKEN.lastIndex = last;
        }
    }
    push(last, text.slice(last));
    return out;
}

/** The string literals on one line of JavaScript, stopping at a line comment. */
function stringLiterals(line) {
    const out = [];
    let i = 0;
    while (i < line.length) {
        const quote = line[i];
        if (quote === '/' && line[i + 1] === '/') break;
        if (quote !== '"' && quote !== "'" && quote !== '`') {
            i++;
            continue;
        }
        let end = i + 1;
        while (end < line.length && line[end] !== quote) end += line[end] === '\\' ? 2 : 1;
        out.push(line.slice(i + 1, end));
        i = end + 1;
    }
    return out;
}

const isCss = (part) => part.includes(';') && part.split(';').every((rule) => !rule.trim() || /^\s*[a-z-]+\s*:\s*\S/i.test(rule));

/**
 * The words for a person in a script: string literals of three words or more, or of two when
 * the first starts with a capital (a label or a message). Comments, class lists, style values
 * and what a template literal interpolates are left out.
 */
export function sourceProse(text) {
    const out = [];
    const lines = text.split('\n');
    for (let i = 0; i < lines.length; i++) {
        if (/^\s*(\/\/|\*|\/\*)|\.(className|classList)\b/.test(lines[i])) continue;
        for (const literal of stringLiterals(lines[i])) {
            const part = literal.replace(/\$\{[^}]*\}/g, ' ').trim();
            const words = part ? part.split(/\s+/) : [];
            const sentence = words.length >= 3 || (words.length === 2 && /^\p{Lu}/u.test(part));
            if (sentence && !isCss(part) && !/\bvar\(|\b\d+px\b/.test(part)) out.push([i + 1, part]);
        }
    }
    return out;
}

function withoutVendorTerms(text, extra = []) {
    let out = text;
    for (const term of [...VENDOR_TERMS, ...extra]) {
        out = out.replace(new RegExp(`\\b${term.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}\\b`, 'gi'), ' ');
    }
    return out;
}

function proseOf(name, ext, text) {
    if (name === RULES_FILE) return [];
    if (ext === '.md') return markdownProse(text);
    if (name === PAGE) return htmlProse(text);
    if (COPY_FILES.has(name)) return sourceProse(text);
    return [];
}

/** Checks one file's text. Returns { errors, warnings }, each a list of { line, message, text }. */
export function checkText(file, text) {
    const errors = [];
    const warnings = [];
    const lines = text.split('\n');
    for (let i = 0; i < lines.length; i++) {
        for (const { pattern, message } of CHARACTERS) {
            if (pattern.test(lines[i])) errors.push({ line: i + 1, message, text: lines[i].trim() });
        }
    }
    const name = file.split(sep).join('/');
    const allowed = ALLOWED[name] ?? [];
    for (const [line, prose] of proseOf(name, extname(file), text)) {
        const shown = prose.trim();
        for (const pattern of ATTRIBUTION) {
            if (pattern.test(prose)) errors.push({ line, message: 'attribution: state the fact and link the source', text: shown });
        }
        const checked = withoutVendorTerms(prose, allowed);
        for (const pattern of STOCK) {
            const found = pattern.exec(checked);
            if (found) warnings.push({ line, message: `stock phrase "${found[0]}"`, text: shown });
        }
        for (const [pattern, message] of AMERICAN) {
            const found = pattern.exec(checked);
            if (found) warnings.push({ line, message: `"${found[0]}": ${message}`, text: shown });
        }
    }
    return { errors, warnings };
}

function* textFiles(dir) {
    for (const name of readdirSync(dir).sort()) {
        const path = join(dir, name);
        if (statSync(path).isDirectory()) {
            if (!SKIP_DIRS.has(name)) yield* textFiles(path);
        } else if ((TEXT.has(extname(name)) || TEXT_NAMES.has(basename(name))) && !SKIP_FILES.has(name)) {
            yield path;
        }
    }
}

/** Checks every text file under root. Returns { errors, warnings }, each entry with its file. */
export function checkRepo(root = ROOT) {
    const errors = [];
    const warnings = [];
    for (const path of textFiles(root)) {
        const file = relative(root, path);
        const found = checkText(file, readFileSync(path, 'utf8'));
        for (const e of found.errors) errors.push({ file, ...e });
        for (const w of found.warnings) warnings.push({ file, ...w });
    }
    return { errors, warnings };
}

export const format = (f) => `${f.file}:${f.line}: ${f.message}\n    ${f.text.slice(0, 140)}`;

if (process.argv[1] === fileURLToPath(import.meta.url)) {
    const { errors, warnings } = checkRepo();
    for (const w of warnings) console.log(`warning ${format(w)}`);
    for (const e of errors) console.log(`error ${format(e)}`);
    console.log(`\n${errors.length} error${errors.length === 1 ? '' : 's'}, ${warnings.length} warning${warnings.length === 1 ? '' : 's'}`);
    process.exit(errors.length ? 1 : 0);
}
