function fmt(level, args) {
  const ts = new Date().toISOString();
  console.log(`[${ts}] [${level}] ${args.map((a) => (a instanceof Error ? a.message : String(a))).join(' ')}`);
}

function errMsg(err) {
  if (err instanceof Error) return err.message;
  if (typeof err === 'string') return err;
  return 'Unknown error';
}

export const log = {
  info: (...args) => fmt('info', args),
  error: (...args) => fmt('error', args),
};

export { errMsg };
