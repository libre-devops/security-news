// Tests for the house rules on wording (AI.md, "Words"): that this repository's own files keep
// them, and that scripts/check-prose.mjs catches what it should. Run with `just test`.
import assert from 'node:assert/strict';
import { join } from 'node:path';
import { test } from 'node:test';

import { checkRepo, checkText, format, htmlProse, markdownProse, sourceProse } from '../check-prose.mjs';

const doc = 'README.md';
const page = 'index.html';
const script = join('js', 'app.js');
const messages = (found) => found.map((f) => f.message);

test('no file breaks a hard rule: dashes, curly quotes, hidden characters, attribution', () => {
    const { errors } = checkRepo();
    assert.equal(errors.length, 0, `\n${errors.map(format).join('\n')}\n`);
});

test('an em dash or an en dash is an error anywhere, code and comments included', () => {
    const files = [join('scripts', 'fetch_feeds.py'), join('.github', 'workflows', 'ci.yml'), 'sw.js', 'justfile', 'manifest.json', doc];
    for (const dash of ['\u2014', '\u2013']) {
        for (const file of files) {
            const { errors } = checkText(file, `first line\nvalue # one ${dash} two\n`);
            assert.equal(errors.length, 1, file);
            assert.match(errors[0].message, /dash character/);
            assert.equal(errors[0].line, 2);
        }
    }
});

test('a curly quote is an error', () => {
    for (const quote of ['\u2018', '\u2019', '\u201c', '\u201d']) {
        const { errors } = checkText(doc, `Ricardo Martins${quote} feed\n`);
        assert.deepEqual(messages(errors), ['curly quote: use a straight quote']);
    }
});

test('the ellipsis character is an error', () => {
    const { errors } = checkText(page, '<p>Loading\u2026</p>\n');
    assert.deepEqual(messages(errors), ['ellipsis character: use three full stops']);
});

test('a non-breaking or zero-width character is an error', () => {
    for (const hidden of ['\u00a0', '\u200b', '\u200c', '\u200d', '\ufeff']) {
        const { errors } = checkText(script, `const label = "Read${hidden}more";\n`);
        assert.deepEqual(messages(errors), ['non-breaking or zero-width character']);
    }
});

test('a plain hyphen, straight quotes and three full stops pass', () => {
    const { errors, warnings } = checkText(doc, 'It\'s a "plain" page - with a range of 2 to 5...\n');
    assert.deepEqual([errors, warnings], [[], []]);
});

test('an attribution phrase is an error in prose', () => {
    for (const line of ['Learn says the limit is 100.', 'According to Microsoft, it is 100.', 'Microsoft says it is 100.', 'The docs say it is 100.']) {
        const { errors } = checkText(doc, `${line}\n`);
        assert.equal(errors.length, 1, line);
        assert.match(errors[0].message, /attribution/);
    }
    assert.deepEqual(checkText(doc, 'The limit is 100 ([limits](https://learn.microsoft.com/x)).\n').errors, []);
});

test('stock phrases and American spellings are warnings', () => {
    const { errors, warnings } = checkText(doc, 'This section covers a robust way to organize the color of a catalog.\n');
    assert.deepEqual(errors, []);
    assert.deepEqual(messages(warnings).sort(), [
        '"catalog": catalogue',
        '"color": UK spelling: -our',
        '"organize": -ise, not -ize',
        'stock phrase "This section covers"',
        'stock phrase "robust"',
    ].sort());
});

test('a date is written day first', () => {
    assert.equal(checkText(doc, 'Checked on December 25, 2026.\n').warnings.length, 1);
    assert.equal(checkText(doc, 'Checked on 25 December 2026.\n').warnings.length, 0);
});

test('a code block in Markdown is skipped for wording, not for characters', () => {
    const text = ['Plain words.', '', '```js', "const color = 'seamless'; // one \u2014 two", '```', '', 'Use `color` here.'].join('\n');
    const { errors, warnings } = checkText(doc, text);
    assert.deepEqual(warnings, []);
    assert.deepEqual(errors.map((e) => [e.line, e.message.split(':')[0]]), [[4, 'dash character']]);
});

test('a longer fence closes only on a fence at least as long', () => {
    const text = ['````md', '```js', 'seamless', '```', 'robust', '````', 'seamless'].join('\n');
    assert.deepEqual(markdownProse(text).map(([line]) => line), [7]);
});

test('the frontmatter of an issue template is read for its words only', () => {
    const text = ['---', 'name: Bug report', 'about: A comprehensive report', 'labels: color', '---', '', 'Plain words.'].join('\n');
    assert.deepEqual(checkText(join('.github', 'ISSUE_TEMPLATE', 'bug_report.md'), text).warnings.map((w) => w.line), [3]);
});

test('the page is read for its text and its described attributes', () => {
    const text = [
        '<!DOCTYPE html>',
        '<meta http-equiv="Content-Security-Policy" content="default-src \'self\'; color center">',
        '<meta name="description" content="A seamless feed">',
        '<!-- a robust comment -->',
        '<style>.box { text-align: center; color: red; }</style>',
        '<script>var color = "a robust center value";</script>',
        '<input class="center" placeholder="Filter by color" aria-label="Search the catalog"/>',
        '<img src="logo.png" alt="A robust logo" title="Our favorite logo" data-title="gray"/>',
        '<p>',
        '    Microsoft says it is 100.',
        '</p>',
    ].join('\n');
    assert.deepEqual(htmlProse(text), [
        [3, 'A seamless feed'],
        [7, 'Filter by color'],
        [7, 'Search the catalog'],
        [8, 'A robust logo'],
        [8, 'Our favorite logo'],
        [10, 'Microsoft says it is 100.'],
    ]);
    const { errors, warnings } = checkText(page, text);
    assert.deepEqual(errors.map((e) => [e.line, e.message.split(':')[0]]), [[10, 'attribution']]);
    assert.deepEqual(warnings.map((w) => w.line), [3, 7, 7, 8, 8]);
});

test('an attribute that runs over several lines keeps its line numbers', () => {
    const text = ['<meta name="description"', '      content="First line', '      a seamless second line"/>'].join('\n');
    assert.deepEqual(htmlProse(text), [[2, 'First line'], [3, 'a seamless second line']]);
});

test('in the page scripts only the words for a person are read', () => {
    const text = [
        '"use strict";',
        '// A robust comment about color, and it\'s "quoted".',
        'const color = productColors[product.id] || "#64748B";',
        'wrapper.style.cssText = "grid-column: 1 / -1; text-align: center; padding: 4rem;";',
        'tag.style.border = `1px solid ${color}44`;',
        'btn.className = "pill active center";',
        'btn.classList.add("pill", "a robust center class");',
        'titleLink.rel = "noopener noreferrer"; // the color of a robust link',
        'showingCount.textContent = `Showing ${result.length} of ${articles.length} favorite articles`;',
        'p2.textContent = "A seamless feed, coming soon.";',
        'expandBtn.textContent = "Favorite colors";',
    ].join('\n');
    assert.deepEqual(sourceProse(text), [
        [9, 'Showing   of   favorite articles'],
        [10, 'A seamless feed, coming soon.'],
        [11, 'Favorite colors'],
    ]);
    for (const file of [script, 'sw.js']) {
        assert.deepEqual(checkText(file, text).warnings.map((w) => w.line), [9, 10, 11]);
    }
});

test('other code is checked for characters only', () => {
    const text = 'SITE_DESCRIPTION = "A robust catalog. Microsoft says the color is gray."\n';
    for (const file of [join('scripts', 'fetch_feeds.py'), join('scripts', 'check-prose.mjs'), join('css', 'styles.css'), 'justfile']) {
        assert.deepEqual(checkText(file, text), { errors: [], warnings: [] }, file);
    }
});

test("a vendor's own term is left alone", () => {
    for (const file of [doc, page]) {
        const text = 'Open the Message Center post in the Microsoft 365 admin center. Defender for Office 365 and the message center are sources.\n';
        assert.deepEqual(checkText(file, text), { errors: [], warnings: [] }, file);
    }
    assert.equal(checkText(doc, 'Put it in the center of the page.\n').warnings.length, 1);
});

test('AI.md may name what the rules forbid, but not use a forbidden character', () => {
    assert.deepEqual(checkText('AI.md', 'Never write "Microsoft says" or robust.\n'), { errors: [], warnings: [] });
    assert.equal(checkText('AI.md', 'Never an em dash \u2014 anywhere.\n').errors.length, 1);
});
