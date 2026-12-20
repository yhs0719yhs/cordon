import type { Assignment, ParsedScript, Pipeline, Redirect, SimpleCommand, Token, Word } from './ast.js';
import { lexWord, tokenize, wordLiteral } from './lexer.js';

const ASSIGN_RE = /^([A-Za-z_][A-Za-z0-9_]*)=/;

function splitAssignment(word: Word): Assignment | null {
  const first = word.parts[0];
  if (!first || first.kind !== 'literal') return null;
  const m = ASSIGN_RE.exec(first.value);
  if (!m) return null;
  const name = m[1];
  const rest = first.value.slice(m[0].length);
  const valueParts = [...(rest ? [{ kind: 'literal' as const, value: rest }] : []), ...word.parts.slice(1)];
  const eqIndex = word.raw.indexOf('=');
  const valueRaw = word.raw.slice(eqIndex + 1);
  const value: Word = valueParts.length ? { raw: valueRaw, parts: valueParts } : lexWord('');
  return { name, value, raw: word.raw };
}

/**
 * Parse a script into pipelines of simple commands.
 * Subshell parentheses and function-definition syntax act as plain boundaries,
 * which is enough for security analysis of the commands inside them.
 */
export function parseScript(source: string): ParsedScript {
  const tokens = tokenize(source);
  const pipelines: Pipeline[] = [];
  const separators: string[] = [];

  let commands: SimpleCommand[] = [];
  let words: Word[] = [];
  let assignments: Assignment[] = [];
  let redirects: Redirect[] = [];
  let cmdStart: number | null = null;
  let cmdEnd = 0;
  let pipelineStart: number | null = null;
  let pipelineEnd = 0;

  const finishCommand = () => {
    if (cmdStart === null) return;
    const raw = source.slice(cmdStart, cmdEnd).trim();
    if (raw) {
      commands.push({ words, assignments, redirects, raw });
      if (pipelineStart === null) pipelineStart = cmdStart;
      pipelineEnd = cmdEnd;
    }
    words = [];
    assignments = [];
    redirects = [];
    cmdStart = null;
    cmdEnd = 0;
  };

  const finishPipeline = (sep: string) => {
    finishCommand();
    if (commands.length) {
      pipelines.push({
        commands,
        raw: source.slice(pipelineStart ?? 0, pipelineEnd).trim(),
      });
      separators.push(sep);
    }
    commands = [];
    pipelineStart = null;
    pipelineEnd = 0;
  };

  for (let i = 0; i < tokens.length; i++) {
    const tok: Token = tokens[i];
    if (tok.type === 'word') {
      if (cmdStart === null) cmdStart = tok.start;
      cmdEnd = tok.end;
      if (words.length === 0) {
        const assign = splitAssignment(tok.word);
        if (assign) {
          assignments.push(assign);
          continue;
        }
      }
      words.push(tok.word);
      continue;
    }
    if (tok.type === 'io') {
      if (cmdStart === null) cmdStart = tok.start;
      cmdEnd = tok.end;
      const next = tokens[i + 1];
      if (next && next.type === 'word') {
        redirects.push({ op: tok.op, target: next.word, fd: tok.fd, heredoc: tok.heredoc });
        cmdEnd = next.end;
        i++;
      } else {
        redirects.push({ op: tok.op, target: lexWord(''), fd: tok.fd, heredoc: tok.heredoc });
      }
      continue;
    }
    // Operator token
    const op = tok.value;
    if (op === '|' || op === '|&') {
      finishCommand();
      continue;
    }
    if (op === '\n') {
      finishPipeline('\n');
      continue;
    }
    finishPipeline(op);
  }
  finishPipeline('');

  // `separators` may be one longer than needed; keep only those between pipelines.
  return { source, pipelines, separators: separators.slice(0, Math.max(0, pipelines.length - 1)) };
}

/** Best-effort literal command name from the first word. */
export function commandName(cmd: SimpleCommand): string {
  const w = cmd.words[0];
  if (!w) return '';
  const lit = wordLiteral(w);
  return lit;
}
