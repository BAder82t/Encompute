// A small Python highlighter for code panels. The panels show source files
// verbatim (the same files the capture scripts execute).

const KW = new Set(["import", "from", "def", "return", "as", "if", "else", "for", "in", "with", "class", "lambda", "and", "or", "not", "None", "True", "False"]);

function esc(s) {
  return s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
}

/** Highlight one line of Python. @returns {string} HTML */
export function highlightLine(line) {
  const re = /(#.*$)|("(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*')|(@[\w.]+)|(\b\d+(?:\.\d+)?(?:e-?\d+)?\b)|([A-Za-z_]\w*)|(\s+)|(.)/g;
  let out = "", m, prevDef = false;
  while ((m = re.exec(line))) {
    const [tok, com, str, dec, num, id] = m;
    if (com) out += `<span class="c">${esc(com)}</span>`;
    else if (str) out += `<span class="s">${esc(str)}</span>`;
    else if (dec) out += `<span class="d">${esc(dec)}</span>`;
    else if (num) out += `<span class="n">${esc(num)}</span>`;
    else if (id) {
      const next = line.slice(re.lastIndex).match(/^\s*\(/);
      if (KW.has(id)) out += `<span class="k">${id}</span>`;
      else if (prevDef || next) out += `<span class="f">${id}</span>`;
      else out += esc(id);
      prevDef = id === "def";
      continue;
    } else out += esc(tok);
    if (!/^\s+$/.test(tok)) prevDef = false;
  }
  return out;
}

/** Find [line, column] of the first occurrence of `needle`. */
export function locate(lines, needle) {
  for (let i = 0; i < lines.length; i++) {
    const c = lines[i].indexOf(needle);
    if (c >= 0) return [i, c];
  }
  throw new Error(`not in code: ${needle}`);
}
