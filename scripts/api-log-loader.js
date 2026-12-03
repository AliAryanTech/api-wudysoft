/**
 * Webpack loader (build-time): membungkus `export default` di pages/api/** dengan withApiLog
 * secara otomatis, sehingga route polos tetap tercatat. File yang sudah memakai withApiLog
 * tidak dibungkus dua kali.
 */
const path = require("path");

const EXPORT_DEFAULT_RE = /(^|\r?\n)export\s+default\s+/;

module.exports = function apiLogLoader(source) {
  if (/\bwithApiLog\b/.test(source) || !EXPORT_DEFAULT_RE.test(source)) return source;

  const logger = path.join(this.rootContext, "lib", "apiLogger.cjs").replace(/\\/g, "/");
  const out = source.replace(EXPORT_DEFAULT_RE, "$1const __wudysoftHandler = ");

  return (
    `import { withApiLog as __wudysoftWithLog } from ${JSON.stringify(logger)};\n` +
    `${out}\n;export default __wudysoftWithLog(__wudysoftHandler);\n`
  );
};
