// Masks secret values in an enriched event. Keys and structure stay as they are,
// because downstream consumers rely on the shape of the manifest.

const MASK = "***";

const LAST_APPLIED = "kubectl.kubernetes.io/last-applied-configuration";

// Lists of { name, value } whose values are always masked. Names cannot be trusted
// to tell which ones are secret: e.g. BROKER=amqp://user:password@host.
const NAME_VALUE_LISTS = new Set(["env", "httpHeaders"]);

const WORD = "(?:pass(?:word|wd|phrase)?|pwd|secret|token|api[-_]?key|access[-_]?key|private[-_]?key|[-_]key(?:[-_]data)?(?![-\\w])|credentials?|cookie|authorization|auth(?![a-z])|\\bsig(?:nature)?(?==))";
const SENSITIVE_KEY = new RegExp(WORD, "i");
// Keys such as secretName, tokenPath or checksum/secrets refer to a secret without containing it.
const REFERENCE_KEY = /^checksum\/|(?:name|namespace|ref|path|file|class|selector|mode|kubeconfig)$/i;
// "external-secrets:v1" is an image tag, not a secret.
const IMAGE_KEYS = new Set(["image", "imageID", "names"]);
const isSensitiveKey = (key) => SENSITIVE_KEY.test(key.replace(/^(?!checksum\/).*\//, "")) && !REFERENCE_KEY.test(key);
const SENSITIVE_FLAG = new RegExp(`^--?[\\w-]*${WORD}[\\w-]*$`, "i");

// $VAR, ${VAR} and $(VAR), lowercase file paths and booleans contain no secret.
const HARMLESS = /^(?:\$\w+|\$\{\w+\}|\$\(\w+\)|(?:\/[a-z0-9._-]+)+|true|false)$/;
// A shell-like value: any mix of quoted and unquoted parts. An unclosed quote runs to the end.
const VALUE = `(?:\\$\\([^)]*\\)|"(?:\\\\.|[^"\\\\])*(?:"|\\\\?$)|'[^']*(?:'|$)|[^\\s"'])+`;

const ASSIGNMENT = new RegExp(`(${WORD}[\\w.-]{0,60})(\\\\*["']?\\s{0,5}(?:=>|[=:])\\s{0,5}(?:(?:Bearer|Basic)\\s+)?)(${VALUE})`, "gi");
const FLAG = new RegExp(`((?<![\\w-])--?[\\w-]{0,60}${WORD}[\\w-]{0,60})(\\s+)(?!-)(${VALUE})`, "gi");
const BASIC_AUTH_FLAG = /((?:^|\s)(?:-u|--user)[\s=]+["']?[^\s:"']+:)[^\s"']+/g;

const AUTH_HEADER = /(authorization\\*["']?\s{0,5}[=:]\s{0,5})[^\s"'$][^"'\n]*/gi;
// Tools that take a password in a short flag. Elsewhere -p and -a mean other things, e.g. mkdir -p.
const PASSWORD_TOOL = "\\b(?:mysql\\w*|mariadb[\\w-]*|mongo\\w*|redis-cli|sshpass|docker login)\\b";
const TOOL_PASSWORD = new RegExp(`(${PASSWORD_TOOL}[^|;&\\n]{0,300}?\\s-[pa]\\s*)(${VALUE})`, "g");
const ECHO_PASSWORD = /((?:echo|printf)\s)[^|;&\n]{1,500}(\|[^|;&\n]{0,200}--password-stdin)/g;

const TOKEN_FORMATS = [
    /-----BEGIN [A-Z ]{0,40}PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z ]{0,40}PRIVATE KEY-----|$)/g,
    /\beyJ[\w-]{10,}\.[\w-]{10,}\.[\w-]*/g,
    /\b(?:AKIA|ASIA)[A-Z0-9]{16}\b/g,
    /\b(?:gh[opsur]_|github_pat_|glpat-|xox[a-z]-|sk-)[\w-]{16,}/g,
];

const maskValue = (value) => (HARMLESS.test(value.replace(/^(["'])(.*)\1$/, "$2")) ? value : MASK);

function maskText(text) {
    const maskPair = (_, key, separator, value) => key + separator + (REFERENCE_KEY.test(key) ? maskText(value) : maskValue(value));
    let out = text;
    for (const format of TOKEN_FORMATS) out = out.replace(format, MASK);
    return out
        .replace(/(:\/\/[^\s"'@/:]{0,256}:)[^\s"']{0,1024}@/g, `$1${MASK}@`)
        .replace(/(:\/\/)[^\s"'@/:]{1,256}@/g, `$1${MASK}@`)
        .replace(/((?<![^\s"'=/])[^\s:"'@/]{1,128}:)[^\s"']{1,256}@(?=(?:tcp|unix)\()/g, `$1${MASK}@`)
        .replace(/(discord(?:app)?\.com\/api\/webhooks\/)[^\s"']+/g, `$1${MASK}`)
        .replace(/(hooks\.slack\.com\/)[^\s"']+/g, `$1${MASK}`)
        .replace(BASIC_AUTH_FLAG, `$1${MASK}`)
        .replace(ECHO_PASSWORD, `$1${MASK} $2`)
        .replace(TOOL_PASSWORD, (_, flag, value) => flag + maskValue(value))
        .replace(AUTH_HEADER, `$1${MASK}`)
        .replace(ASSIGNMENT, maskPair)
        .replace(FLAG, maskPair);
}

function maskString(text, key) {
    if (/^\s*[[{]/.test(text)) {
        try {
            const parsed = JSON.parse(text);
            const masked = JSON.stringify(maskNode(parsed));
            return masked === JSON.stringify(parsed) ? text : masked;
        } catch {
            // Not JSON, handled as text below.
        }
    }
    if (key === LAST_APPLIED) return MASK;
    if (key && isSensitiveKey(key)) return text && maskValue(text);
    return maskText(text);
}

// Short password flags only make sense together with the tool, which may be in command or args.
function maskToolFlags(container) {
    const words = [container.command, container.args].flatMap((list) => (Array.isArray(list) ? list : []));
    if (!new RegExp(`^(?:\\S*/)?${PASSWORD_TOOL}`).test(words.slice(0, 2).join(" "))) return container;
    const maskList = (list) => list.map((item, i) => {
        if (/^-[pa]$/.test(list[i - 1])) return maskValue(item);
        return /^-p./.test(item) ? `-p${maskValue(item.slice(2))}` : item;
    });
    const out = { ...container };
    for (const k of ["command", "args"]) if (Array.isArray(out[k])) out[k] = maskList(out[k]);
    return out;
}

function maskNode(node, key) {
    if (typeof node === "string") return maskString(node, key);
    if (Array.isArray(node)) {
        return node.map((item, i) => {
            if (NAME_VALUE_LISTS.has(key) && item && item.value) return { ...maskNode(item), value: MASK };
            // ["--password", "value"]
            const previous = node[i - 1];
            if (typeof item === "string" && typeof previous === "string" && SENSITIVE_FLAG.test(previous) && !REFERENCE_KEY.test(previous) && !item.startsWith("-")) {
                return maskValue(item);
            }
            if (typeof item === "string" && /^(?:-u|--user)$/.test(previous)) return item.replace(/^([^:]+:).+$/s, `$1${MASK}`);
            return maskNode(item);
        });
    }
    if (node && typeof node === "object") {
        return maskToolFlags(Object.fromEntries(Object.entries(node).map(([k, v]) => [k, IMAGE_KEYS.has(k) ? v : maskNode(v, k)])));
    }
    return node;
}

// Works on the JSON form, which is exactly what is sent to the webhook.
const maskEvent = (event) => maskNode(JSON.parse(JSON.stringify(event)));

module.exports = { maskEvent, MASK };
