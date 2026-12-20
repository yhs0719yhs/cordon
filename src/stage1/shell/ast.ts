/** Tokens and AST for the POSIX-ish shell subset Cordon understands. */

export type WordPart =
  | { kind: 'literal'; value: string }
  | { kind: 'single'; value: string }
  | { kind: 'double'; value: string }
  | { kind: 'ansi'; value: string }
  | { kind: 'var'; value: string; raw: string; quoted?: boolean }
  | { kind: 'cmdsub'; value: string; backtick?: boolean; quoted?: boolean }
  | { kind: 'procsub'; value: string }
  | { kind: 'arith'; value: string; quoted?: boolean }
  | { kind: 'glob'; value: string };

export interface Word {
  raw: string;
  parts: WordPart[];
}

export interface Assignment {
  name: string;
  value: Word;
  raw: string;
}

export interface Redirect {
  op: string;
  target: Word;
  fd?: number;
  heredoc?: string;
}

export interface SimpleCommand {
  words: Word[];
  assignments: Assignment[];
  redirects: Redirect[];
  raw: string;
}

export interface Pipeline {
  commands: SimpleCommand[];
  raw: string;
}

export interface ParsedScript {
  source: string;
  pipelines: Pipeline[];
  separators: string[];
}

export type Token =
  | { type: 'word'; word: Word; start: number; end: number }
  | { type: 'op'; value: string; start: number; end: number }
  | { type: 'io'; op: string; fd?: number; heredoc?: string; start: number; end: number };
