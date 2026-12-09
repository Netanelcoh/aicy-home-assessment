// Everything goes to stderr so stdout stays clean for the final summary.
export type Logger = {
  info: (msg: string) => void;
  warn: (msg: string) => void;
  error: (msg: string) => void;
};

export const consoleLogger: Logger = {
  info: (msg) => process.stderr.write(`[info] ${msg}\n`),
  warn: (msg) => process.stderr.write(`[warn] ${msg}\n`),
  error: (msg) => process.stderr.write(`[error] ${msg}\n`),
};

export const silentLogger: Logger = {
  info: () => {},
  warn: () => {},
  error: () => {},
};
