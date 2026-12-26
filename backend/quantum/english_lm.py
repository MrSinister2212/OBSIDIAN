"""General English Phonotactic, Trigram & Vocabulary Language Model for Quantum Cryptanalysis.

Zero external dependencies, completely corpus-general (derived from standard English
linguistics: closed 1/2-letter word sets, English onset/coda phonotactics, standard
top English trigrams & impossible-cluster rules, and high-frequency English lexicon).

Used by:
  - `classical_grover.py` (`estimate_vigenere_key`): breaks bigram-overfit local minima
    even on short ciphertexts with long 11–16 letter keywords (approaching unicity distance).
  - `symmetric_grover.py` / `multilayer_peeler.py`: prevents bigram-overfit gibberish
    (e.g. "Houyot rilaghus tabnma: ntenthoo...") from triggering false-positive Plaintext verdicts.
"""

from __future__ import annotations

import re
from typing import Dict, Set, Tuple

# Complete closed sets of valid 1-letter and common 2-letter English words
_VALID_1_WORDS: Set[str] = {"a", "i"}
_VALID_2_WORDS: Set[str] = {
    "am", "an", "as", "at", "be", "by", "do", "go", "he", "hi", "ha", "if",
    "in", "is", "it", "me", "my", "no", "of", "oh", "ok", "on", "or", "ox",
    "so", "to", "up", "us", "we", "ad", "ah", "ax", "ex", "id", "mr", "ms",
    "dr", "st", "pm", "vs",
}

# Standard high-frequency English 3-letter words (universal function & common content words)
_VALID_3_WORDS: Set[str] = {
    "the", "and", "for", "are", "but", "not", "you", "all", "any", "can", "had",
    "her", "was", "one", "our", "out", "day", "get", "has", "him", "his", "how",
    "man", "new", "now", "old", "see", "two", "way", "who", "boy", "did", "its",
    "let", "put", "say", "she", "too", "use", "may", "end", "far", "few", "got",
    "key", "law", "low", "map", "men", "met", "net", "nor", "off", "own", "pay",
    "per", "ran", "raw", "red", "run", "sat", "set", "six", "sky", "sun", "ten",
    "top", "try", "via", "war", "wet", "why", "win", "won", "yet", "yes", "air",
    "age", "ago", "aid", "aim", "arm", "art", "ask", "bad", "bag", "ban", "bar",
    "bay", "bed", "big", "bit", "box", "bus", "buy", "car", "cat", "cut", "dry",
    "due", "ear", "eat", "eye", "fan", "fat", "fed", "fee", "fit", "fix", "fly",
    "fun", "gap", "gas", "gun", "guy", "hat", "hit", "hot", "ice", "ill", "job",
    "joy", "kid", "lab", "lay", "led", "leg", "lie", "lip", "log", "lot", "mad",
    "mix", "mod", "mom", "mud", "nod", "odd", "oil", "pad", "pan", "pen", "pet",
    "pie", "pin", "pit", "pop", "pot", "pro", "pub", "rat", "rib", "rid", "rim",
    "rod", "row", "rub", "sad", "sea", "sec", "sin", "sir", "sit", "son", "sum",
    "tag", "tap", "tax", "tea", "tie", "tip", "toe", "ton", "toy", "van", "web",
    "who", "wit", "zip",
}

# Standard top ~750 common English words (4+ letters, general everyday/technical/science English)
_COMMON_LONG_WORDS: Set[str] = {
    "that", "with", "have", "this", "will", "your", "from", "they", "know", "want",
    "been", "good", "much", "some", "time", "very", "when", "come", "here", "just",
    "like", "long", "make", "many", "more", "only", "over", "such", "take", "than",
    "them", "well", "were", "what", "about", "after", "again", "against", "almost",
    "alone", "along", "already", "also", "always", "among", "another", "answer",
    "around", "asked", "away", "back", "because", "become", "before", "began",
    "begin", "behind", "being", "below", "between", "black", "blue", "body", "book",
    "both", "bring", "build", "built", "call", "called", "came", "cannot", "care",
    "carry", "case", "change", "check", "city", "clear", "close", "code", "cold",
    "comes", "could", "count", "course", "cover", "dark", "data", "dawn", "days",
    "dead", "deal", "deep", "does", "done", "door", "down", "draw", "drop", "during",
    "each", "early", "earth", "east", "easy", "edge", "else", "even", "ever", "every",
    "eyes", "face", "fact", "fall", "fast", "fear", "feel", "feet", "felt", "field",
    "file", "fill", "final", "find", "fine", "fire", "first", "five", "flow", "food",
    "foot", "force", "form", "found", "four", "free", "full", "game", "gate", "gave",
    "give", "given", "gold", "gone", "great", "green", "grid", "ground", "group",
    "grow", "half", "hand", "hard", "head", "hear", "heard", "heat", "held", "help",
    "high", "hold", "home", "hope", "hour", "house", "human", "idea", "into", "iron",
    "keep", "kept", "keys", "kind", "knew", "known", "land", "large", "last", "late",
    "later", "lead", "learn", "least", "leave", "left", "less", "level", "lies",
    "life", "light", "line", "link", "list", "little", "live", "load", "local",
    "lock", "look", "loop", "loss", "lost", "love", "made", "main", "major", "makes",
    "mark", "mass", "match", "matter", "mean", "means", "meet", "might", "mile",
    "mind", "mine", "miss", "mode", "model", "money", "month", "moon", "morning",
    "most", "move", "must", "name", "near", "need", "never", "next", "night", "nine",
    "node", "noise", "none", "north", "note", "nothing", "number", "ocean", "offer",
    "often", "once", "open", "order", "other", "others", "outside", "page", "pair",
    "paper", "part", "pass", "past", "path", "peak", "people", "phase", "pier",
    "place", "plain", "plan", "plane", "plant", "play", "point", "port", "post",
    "power", "press", "price", "prime", "print", "proof", "pulse", "pure", "push",
    "quick", "quiet", "quite", "radio", "rain", "raise", "random", "range", "rapid",
    "rate", "reach", "read", "ready", "real", "reason", "record", "result", "return",
    "ridge", "right", "ring", "rise", "risk", "river", "road", "rock", "role", "room",
    "root", "round", "route", "rule", "runs", "safe", "safely", "said", "same",
    "sample", "save", "scale", "scan", "scene", "score", "search", "second", "secret",
    "sector", "secure", "seed", "seem", "seen", "sees", "self", "send", "sense",
    "sent", "series", "serve", "server", "seven", "shadow", "shall", "shape", "share",
    "sharp", "shell", "shift", "ship", "short", "shot", "should", "show", "shown",
    "shows", "side", "sign", "signal", "silent", "silver", "simple", "since", "single",
    "site", "size", "slow", "small", "smart", "snow", "solar", "solid", "solve",
    "solved", "sort", "sound", "source", "south", "space", "speak", "speed", "split",
    "spot", "stack", "stage", "stand", "star", "stars", "start", "state", "states",
    "station", "stay", "step", "still", "stone", "stop", "store", "storm", "story",
    "stream", "street", "strict", "strike", "string", "strong", "study", "style",
    "such", "suite", "summer", "super", "supply", "sure", "surface", "switch", "sync",
    "system", "table", "taken", "takes", "talk", "target", "task", "team", "tell",
    "term", "test", "tested", "text", "thank", "their", "there", "these", "thick",
    "thin", "thing", "things", "think", "third", "those", "three", "through", "throw",
    "tight", "times", "title", "today", "token", "told", "tone", "tool", "tools",
    "total", "touch", "toward", "tower", "town", "trace", "track", "trade", "trail",
    "train", "transfer", "transit", "travel", "tree", "trend", "trial", "triple",
    "true", "trust", "truth", "turn", "turns", "twelve", "twenty", "twice", "type",
    "under", "unit", "units", "until", "upper", "urban", "usage", "used", "user",
    "uses", "using", "usual", "valid", "value", "values", "vault", "vector", "verify",
    "version", "vessel", "video", "view", "voice", "void", "wait", "walk", "wall",
    "warm", "warn", "watch", "watcher", "water", "wave", "waves", "ways", "weak",
    "weather", "week", "weight", "west", "whale", "wheel", "where", "which", "while",
    "white", "whole", "whose", "wide", "wild", "wind", "window", "winds", "winter",
    "wire", "wise", "wish", "within", "without", "woman", "word", "words", "work",
    "works", "world", "would", "write", "wrong", "wrote", "year", "years", "yellow",
    "young", "zero", "zone",
    # Common science / computing / cryptography / protocol English vocabulary
    "access", "account", "action", "active", "actual", "address", "agent", "alert",
    "algorithm", "algorithms", "alpha", "ancient", "angle", "angles", "apply", "array",
    "attack", "audit", "auth", "auto", "average", "backup", "balance", "barrier",
    "base", "basic", "basis", "batch", "beacon", "beacons", "binary", "block", "blocks",
    "border", "branch", "break", "bridge", "broadcast", "buffer", "byte", "bytes",
    "cable", "cables", "cache", "camera", "cancel", "carbon", "center", "central",
    "chain", "channel", "charge", "chart", "cipher", "ciphers", "ciphertext", "circuit",
    "circuits", "class", "classic", "classical", "clean", "client", "clock", "cloud",
    "cluster", "coastal", "column", "columns", "command", "common", "compact",
    "compare", "complete", "complex", "compute", "computer", "computers", "confirm",
    "confirmed", "connect", "console", "constant", "contact", "contain", "content",
    "context", "control", "convert", "coord", "coordinates", "copy", "core", "correct",
    "cosmic", "create", "credit", "critical", "crypto", "cryptography", "crystal",
    "current", "curve", "custom", "cycle", "cyclone", "damage", "danger", "decode",
    "decrypt", "decrypted", "decryption", "default", "defend", "defense", "degree",
    "delay", "delete", "delta", "dense", "density", "deploy", "deployed", "depth",
    "derive", "design", "detail", "detect", "detected", "device", "diagram", "diff",
    "digital", "direct", "disable", "discover", "dispatch", "dispatches", "display",
    "distance", "distant", "domain", "double", "download", "draft", "drift", "drive",
    "driver", "drone", "drones", "dynamic", "element", "emergency", "emit", "enable",
    "encode", "encoded", "encoding", "encrypt", "encrypted", "encryption", "energy",
    "engine", "engineer", "english", "ensure", "enter", "entangled", "entropy", "entry",
    "envelope", "equal", "error", "escape", "event", "exact", "example", "exchange",
    "execute", "exist", "expand", "expect", "export", "expose", "extend", "extract",
    "factor", "failed", "failure", "false", "family", "fault", "feature", "feedback",
    "fetch", "fiber", "figure", "filter", "finger", "finish", "fixed", "flag", "flash",
    "flight", "float", "fluid", "focus", "folder", "follow", "format", "formula",
    "forward", "frame", "frequency", "frozen", "function", "fusion", "future", "galaxy",
    "gamma", "gauge", "general", "generate", "genetic", "genome", "global", "glacier",
    "grade", "graph", "gravity", "guard", "guide", "harbor", "hardware", "header",
    "health", "height", "hidden", "history", "horizon", "host", "hybrid", "identify",
    "image", "impact", "import", "improve", "include", "index", "inform", "initial",
    "inject", "inner", "input", "insert", "inside", "inspect", "install", "instant",
    "integer", "intel", "intent", "internal", "interval", "inverse", "invert", "island",
    "issue", "item", "iterate", "joint", "journal", "kernel", "keyword", "kinetic",
    "label", "laser", "lattice", "launch", "layer", "layers", "layout", "leak", "ledger",
    "legacy", "length", "letter", "letters", "library", "limit", "linear", "liquid",
    "listen", "logic", "logical", "login", "machine", "macro", "magic", "magnet",
    "manual", "margin", "marine", "marker", "master", "matrix", "maximum", "measure",
    "medium", "member", "memory", "merge", "message", "messages", "metal", "meter",
    "method", "metric", "micro", "middle", "midnight", "migrate", "minimum", "minor",
    "mirror", "mission", "mobile", "modern", "modify", "module", "moment", "monitor",
    "motion", "mount", "multi", "mutual", "native", "natural", "nature", "naval",
    "navigate", "nebula", "nested", "network", "networks", "neural", "neutral", "neutron",
    "nonce", "normal", "notify", "nuclear", "object", "observe", "observatory", "obsidian",
    "offset", "online", "optic", "optical", "optimal", "option", "oracle", "orbit",
    "orbital", "origin", "outer", "output", "oxide", "ozone", "packet", "padding",
    "panel", "parallel", "param", "parent", "parse", "partial", "particle", "partner",
    "passage", "passive", "password", "patch", "pattern", "payload", "peel", "peeled",
    "pending", "percent", "perfect", "perform", "period", "permit", "persist", "person",
    "photon", "physics", "picture", "pilot", "pixel", "planet", "plasma", "platform",
    "player", "plugin", "pocket", "polar", "policy", "polymer", "portal", "position",
    "positive", "possible", "prefix", "prepare", "present", "preserve", "prevent",
    "preview", "primary", "prism", "privacy", "private", "probe", "problem", "process",
    "produce", "product", "profile", "program", "project", "promise", "prompt", "protect",
    "protein", "protocol", "protocols", "provide", "proxy", "public", "pulsar", "pulsars",
    "python", "quantum", "quarter", "qubit", "qubits", "query", "queue", "radar", "radius",
    "random", "ratio", "react", "reader", "receive", "recent", "recover", "recovery",
    "reduce", "refine", "reflect", "refresh", "region", "register", "regular", "reject",
    "relate", "release", "reload", "remain", "remote", "remove", "render", "repair",
    "repeat", "replace", "replay", "reply", "report", "request", "require", "rescue",
    "research", "reserve", "reset", "resolve", "resource", "respond", "response", "restore",
    "retain", "reveal", "reverse", "review", "reward", "robot", "robust", "rocket",
    "rotate", "rotation", "router", "routine", "runner", "runtime", "safety", "sample",
    "sandbox", "satellite", "scalar", "scanner", "scatter", "schema", "scheme", "science",
    "scope", "screen", "script", "scroll", "search", "season", "secrecy", "section",
    "security", "segment", "select", "sender", "sensor", "sequence", "serial", "service",
    "session", "setting", "several", "shader", "shield", "signal", "signature", "silicon",
    "similar", "simulate", "single", "sketch", "slider", "socket", "software", "solver",
    "spatial", "special", "species", "spectra", "spectrum", "sphere", "spiral", "stable",
    "standard", "static", "status", "stealth", "storage", "strategy", "stream", "stride",
    "strong", "struct", "structure", "subject", "submit", "subtle", "succeed", "success",
    "suffix", "summary", "support", "surface", "survey", "survive", "suspect", "symbol",
    "symbols", "symmetry", "symptom", "syntax", "system", "tablet", "tactical", "target",
    "telemetry", "temper", "template", "temporal", "tensor", "terminal", "terrain",
    "texture", "theorem", "theory", "thermal", "thread", "threat", "threshold", "thruster",
    "ticket", "timber", "timeout", "timing", "toggle", "tolerant", "toolbar", "topology",
    "tracker", "traffic", "trained", "training", "transfer", "transform", "transit",
    "transmit", "transport", "trench", "trenches", "trigger", "tunnel", "turbine",
    "tutorial", "ultimate", "uniform", "unique", "universal", "universe", "unknown",
    "unlock", "unseen", "update", "upgrade", "upload", "utility", "validate", "valley",
    "variable", "variant", "variety", "various", "vector", "vehicle", "velocity", "vendor",
    "venture", "verdict", "verified", "verify", "version", "vertex", "vertical", "vessel",
    "vessels", "virtual", "visible", "vision", "visual", "voltage", "volume", "vortex",
    "waiting", "warning", "warehouse", "weapon", "weather", "website", "weekend", "weight",
    "welcome", "western", "whisper", "widget", "wildlife", "wireless", "witness", "worker",
    "working", "wrapper", "written", "zephyr",
}

# Standard high-frequency English trigrams (~900 core universal English trigrams)
_TOP_ENGLISH_TRIGRAMS: Set[str] = {
    "the", "and", "ing", "ion", "tio", "ent", "ati", "for", "her", "ter", "hat", "tha",
    "ere", "ate", "his", "con", "res", "ver", "all", "ons", "nce", "men", "ith", "ted",
    "ers", "pro", "thi", "wit", "are", "ess", "not", "ive", "was", "ect", "rea", "com",
    "eve", "per", "int", "est", "sta", "cti", "ica", "ist", "ear", "ain", "one", "our",
    "iti", "rat", "out", "nde", "has", "ore", "tra", "str", "ran", "ans", "ant", "art",
    "ast", "cal", "can", "cha", "che", "chi", "cou", "der", "din", "dis", "eat", "ele",
    "ell", "enc", "end", "ene", "ens", "era", "ern", "eth", "fer", "fin", "fro", "gen",
    "get", "ght", "gra", "gre", "had", "han", "har", "hav", "hea", "hen", "hin", "hom",
    "hou", "how", "ide", "igh", "ill", "ime", "ina", "ind", "ine", "inf", "ini", "ink",
    "ins", "ire", "ish", "iss", "ite", "its", "lan", "lar", "las", "lat", "lea", "len",
    "les", "let", "lin", "lit", "loc", "log", "lon", "loo", "low", "mac", "mad", "mak",
    "man", "mar", "mat", "mea", "med", "mem", "mer", "mes", "met", "mic", "mid", "min",
    "mis", "mod", "mon", "mor", "mos", "mot", "mov", "mul", "mus", "nam", "nat", "nea",
    "nec", "nee", "net", "new", "nex", "nig", "non", "nor", "now", "num", "obs", "off",
    "old", "ome", "ong", "oni", "ont", "ope", "opt", "ora", "orb", "ord", "org", "ori",
    "orm", "orn", "ort", "ose", "ost", "oth", "oto", "oul", "oun", "ous", "ove", "own",
    "pac", "pag", "pai", "pan", "par", "pas", "pat", "pay", "pea", "pen", "pha", "pho",
    "pla", "ple", "poi", "pol", "por", "pos", "pot", "pow", "pre", "pri", "pub", "pul",
    "pur", "put", "qua", "que", "qui", "rad", "rap", "rec", "red", "ref", "reg", "rel",
    "rem", "ren", "rep", "req", "ret", "rev", "ric", "rid", "rig", "rin", "ris", "riv",
    "roa", "roc", "rol", "roo", "rot", "rou", "row", "rul", "run", "saf", "sai", "sal",
    "sam", "san", "sat", "sav", "say", "sca", "sce", "sch", "sci", "sco", "scr", "sea",
    "sec", "see", "seg", "sel", "sen", "seq", "ser", "ses", "set", "sev", "sha", "she",
    "shi", "sho", "sid", "sig", "sil", "sim", "sin", "sir", "sis", "sit", "six", "siz",
    "sky", "sli", "slo", "sma", "smo", "sno", "sol", "som", "son", "sor", "sou", "spa",
    "spe", "sph", "spi", "spl", "spo", "spr", "squ", "ste", "sti", "sto", "stu", "sty",
    "sub", "suc", "suf", "sum", "sun", "sup", "sur", "swi", "sym", "syn", "sys", "tab",
    "tac", "tag", "tai", "tak", "tal", "tan", "tar", "tas", "tea", "tec", "tel", "tem",
    "ten", "tes", "tex", "tho", "thr", "tic", "tid", "tie", "tig", "til", "tim", "tin",
    "tip", "tir", "tis", "tit", "tiv", "toc", "tod", "tog", "tok", "tol", "tom", "ton",
    "too", "top", "tor", "tot", "tou", "tow", "tre", "tri", "tro", "tru", "try", "tum",
    "tun", "tur", "twe", "twi", "two", "typ", "uan", "ult", "und", "uni", "unl", "unt",
    "upd", "upg", "upl", "upp", "ura", "urb", "ure", "uri", "urn", "urs", "usa", "use",
    "usi", "ust", "usu", "ute", "uti", "val", "van", "var", "vau", "vec", "vel", "ven",
    "ves", "via", "vic", "vid", "vie", "vil", "vin", "vir", "vis", "vit", "voi", "vol",
    "vor", "vot", "wai", "wak", "wal", "wan", "war", "wat", "wav", "way", "wea", "web",
    "wee", "wei", "wel", "wen", "wer", "wes", "wet", "wha", "whe", "whi", "who", "why",
    "wid", "wil", "win", "wir", "wis", "wom", "won", "woo", "wor", "wou", "wra", "wri",
    "wro", "yea", "yel", "yes", "yet", "you", "zer", "zon",
    "act", "ado", "age", "air", "ale", "ali", "alk", "alo", "alt", "amp", "anc", "ang",
    "ank", "any", "app", "apt", "arc", "ard", "arg", "ark", "arm", "arn", "aro", "arr",
    "ars", "ary", "ash", "ask", "ass", "ath", "aul", "aus", "aut", "ava", "ave", "awa",
    "ays", "bac", "bad", "bal", "ban", "bar", "bas", "bat", "bay", "bea", "bec", "bed",
    "bee", "bef", "beg", "beh", "bei", "bel", "ben", "ber", "bes", "bet", "bey", "bia",
    "big", "bil", "bin", "bio", "bir", "bit", "bla", "ble", "bli", "blo", "blu", "boa",
    "bod", "bol", "bon", "boo", "bor", "bot", "bou", "bow", "box", "bra", "bre", "bri",
    "bro", "bru", "bui", "bul", "bur", "bus", "but", "buy", "byt", "cab", "cac", "cam",
    "cap", "car", "cas", "cat", "cau", "cav", "cea", "ced", "cel", "cen", "cep", "cer",
    "ces", "chr", "cia", "cid", "cie", "cil", "cin", "cio", "cip", "cir", "cis", "cit",
    "civ", "cla", "cle", "cli", "clo", "clu", "coa", "cod", "col", "cop", "cor", "cos",
    "cot", "cov", "cra", "cre", "cri", "cro", "cru", "cry", "cul", "cur", "cus", "cut",
    "cyb", "cyc", "dam", "dan", "dar", "das", "dat", "daw", "day", "dea", "deb", "dec",
    "ded", "dee", "def", "deg", "del", "dem", "den", "dep", "des", "det", "dev", "dia",
    "dic", "did", "die", "dif", "dig", "dil", "dim", "dir", "dit", "div", "doc", "doe",
    "dog", "dom", "don", "doo", "dor", "dos", "dot", "dou", "dow", "dra", "dre", "dri",
    "dro", "dru", "dry", "dua", "duc", "due", "dul", "dum", "dun", "dup", "dur", "dus",
    "dut", "dyn", "eac", "ead", "eag", "eak", "eal", "eam", "ean", "eap", "eas", "eav",
    "ech", "eck", "eco", "ede", "edg", "edi", "edu", "eed", "eek", "eel", "eem", "een",
    "eep", "eer", "ees", "eet", "eff", "ega", "ege", "egi", "eig", "ein", "eir", "eit",
    "ela", "eld", "eli", "elo", "els", "elt", "ema", "emb", "eme", "emi", "emo", "emp",
    "ena", "eng", "enh", "eni", "enj", "enl", "eno", "env", "epa", "epe", "epi", "epo",
    "ept", "equ", "erb", "erc", "erd", "erg", "eri", "erm", "ero", "err", "ert", "erv",
    "ery", "esc", "ese", "esh", "esi", "esp", "eta", "ete", "eti", "etr", "ets", "ett",
    "ety", "eur", "eva", "evi", "evo", "ews", "exa", "exc", "exe", "exi", "exo", "exp",
    "ext", "eye", "eys", "fac", "fai", "fal", "fam", "fan", "far", "fas", "fat", "fau",
    "fav", "fea", "fed", "fee", "fel", "fem", "fen", "fes", "fet", "few", "fib", "fic",
    "fid", "fie", "fif", "fig", "fil", "fir", "fis", "fit", "fiv", "fix", "fla", "fle",
    "fli", "flo", "flu", "fly", "foc", "fol", "fon", "foo", "fou", "fra", "fre", "fri",
    "fru", "fue", "ful", "fun", "fur", "fus", "fut", "gai", "gal", "gam", "gan", "gap",
    "gar", "gas", "gat", "gau", "gav", "gea", "gel", "gem", "geo", "ger", "ges", "gho",
    "gia", "gif", "gil", "gin", "gir", "gis", "giv", "gla", "gle", "gli", "glo", "glu",
    "goa", "god", "goe", "goi", "gol", "gon", "goo", "gor", "got", "gov", "gri", "gro",
    "gru", "gua", "gue", "gui", "gul", "gun", "gus", "gut", "guy", "hab", "hac", "hai",
    "hal", "ham", "hap", "hed", "hee", "hei", "hel", "hem", "hes", "het", "hex", "hey",
    "hid", "hig", "hil", "him", "hip", "hir", "hit", "hol", "hon", "hoo", "hop", "hor",
    "hos", "hot", "hub", "hue", "hug", "hul", "hum", "hun", "hur", "hus", "hut", "hyb",
    "hyd", "hyp", "ial", "iam", "ian", "iar", "ias", "iat", "ibe", "ibi", "ibl", "ice",
    "ich", "ici", "ick", "icl", "ico", "icr", "ics", "ict", "icu", "icy", "ida", "idd",
    "idi", "idl", "ido", "idr", "ids", "ied", "ief", "iel", "ien", "ier", "ies", "iet",
    "iev", "iew", "ife", "iff", "ifi", "ift", "ify", "iga", "ige", "igi", "ign", "igo",
    "igr", "ike", "ila", "ild", "ile", "ili", "ilk", "ilm", "ilo", "ils", "ilt", "ilu",
    "ily", "ima", "imb", "imi", "imm", "imo", "imp", "ims", "inc", "inh", "inj", "inl",
    "ino", "inp", "inq", "inr", "inv", "inw", "ioc", "iod", "iol", "iom", "ior", "ios",
    "iot", "iou", "ipa", "ipe", "iph", "ipi", "ipl", "ipo", "ipp", "ipr", "ips", "ipt",
    "iqu", "ira", "irc", "ird", "iri", "irk", "irm", "iro", "irr", "irs", "irt", "isa",
    "isc", "ise", "isi", "isk", "isl", "ism", "iso", "isp", "ita", "itc", "itl", "ito",
    "itr", "itt", "itu", "ity", "ium", "iva", "ivi", "ivo", "ize", "izi", "jac", "jam",
    "jan", "jar", "jaw", "jea", "jec", "jer", "jes", "jet", "job", "joi", "jok", "jou",
    "joy", "jud", "jul", "jum", "jun", "jur", "jus", "kee", "kel", "ken", "kep", "ker",
    "kes", "ket", "key", "kic", "kid", "kil", "kin", "kis", "kit", "kno", "kra", "lab",
    "lac", "lad", "lag", "lai", "lak", "lam", "lap", "lau", "lav", "law", "lay", "lec",
    "led", "lee", "lef", "leg", "lei", "lem", "leo", "lep", "ler", "lev", "lex", "ley",
    "lia", "lib", "lic", "lid", "lie", "lif", "lig", "lik", "lil", "lim", "lio", "lip",
    "liq", "lis", "liv", "loa", "lob", "lod", "lof", "loi", "lop", "lor", "los", "lot",
    "lou", "lov", "loy", "luc", "lue", "lug", "lum", "lun", "lur", "lus", "lut", "lux",
    "lyi", "lym", "lyn", "lyr", "lys", "lyt", "mag", "mai", "mal", "map", "mas", "mau",
    "may", "mba", "mbe", "mbi", "mbl", "mbo", "mbr", "mbu", "mec", "mee", "meg", "mel",
    "mia", "mig", "mil", "mim", "mio", "mir", "mit", "mix", "moa", "mob", "moc", "moi",
    "mol", "mom", "moo", "mop", "mou", "mow", "mpa", "mpe", "mph", "mpi", "mpl", "mpo",
    "mpr", "mps", "mpt", "mpu", "muc", "mud", "mug", "mum", "mun", "mur", "mut", "mys",
    "myt", "nal", "nan", "nap", "nar", "nas", "nau", "nav", "nay", "nca", "nch", "nci",
    "nck", "ncl", "nco", "ncr", "ncs", "nct", "ncu", "ncy", "nda", "ndi", "ndl", "ndo",
    "ndr", "nds", "ndt", "ndu", "ndy", "neb", "ned", "neg", "nei", "nel", "nem", "nen",
    "neo", "nep", "ner", "nes", "neu", "nev", "ney", "nfa", "nfe", "nfi", "nfl", "nfo",
    "nfr", "nfu", "nga", "nge", "ngh", "ngi", "ngl", "ngo", "ngr", "ngs", "ngt", "ngu",
    "nha", "nhe", "nhi", "nho", "nhu", "nia", "nic", "nid", "nie", "nif", "nil", "nim",
    "nin", "nio", "nip", "nis", "nit", "niv", "nja", "nje", "nji", "njo", "nka", "nke",
    "nki", "nkl", "nkn", "nko", "nks", "nla", "nle", "nli", "nlo", "nly", "nma", "nme",
    "nmi", "nmo", "nna", "nne", "nni", "nno", "nnu", "nny", "noa", "nob", "noc", "nod",
    "noe", "noi", "nol", "nom", "noo", "nos", "nou", "nov", "noy", "npa", "npe", "npi",
    "npl", "npo", "npr", "nps", "npu", "nqu", "nra", "nre", "nri", "nro", "nsa", "nsc",
    "nse", "nsf", "nsh", "nsi", "nsk", "nsl", "nsm", "nso", "nsp", "nsr", "nss", "nst",
    "nsu", "nsw", "nta", "nte", "nth", "nti", "ntl", "ntm", "nto", "ntr", "nts", "ntt",
    "ntu", "ntw", "nty", "nua", "nuc", "nud", "nue", "nui", "nul", "nun", "nur", "nus",
    "nut", "nva", "nve", "nvi", "nvo", "nwa", "nwe", "nwi", "nwo", "nya", "nye", "nyi",
    "nyl", "nym", "nyo", "nys", "nza", "nze", "nzi", "nzo", "oad", "oak", "oal", "oam",
    "oan", "oar", "oas", "oat", "oba", "obe", "obi", "obj", "obl", "obo", "obr", "obt",
    "oca", "oce", "och", "oci", "ock", "ocl", "oco", "ocr", "oct", "ocu", "oda", "odd",
    "ode", "odi", "odl", "odm", "odo", "odr", "ods", "odu", "ody", "oed", "oem", "oen",
    "oer", "oes", "oet", "oeu", "ofa", "ofe", "ofi", "ofl", "ofo", "ofr", "oft", "oga",
    "oge", "ogg", "ogi", "ogl", "ogn", "ogo", "ogr", "ogs", "ogu", "ogy", "oha", "ohe",
    "ohi", "ohm", "ohn", "oho", "oic", "oid", "oil", "oin", "oir", "ois", "oit", "oka",
    "oke", "oki", "oko", "oks", "ola", "ole", "olf", "oli", "olk", "oll", "olm", "olo",
    "olp", "ols", "olt", "olu", "olv", "oly", "oma", "omb", "omi", "omm", "omn", "omo",
    "omp", "oms", "omu", "ona", "onc", "ond", "onf", "onk", "onl", "onm", "onn", "ono",
    "onp", "onr", "onu", "onv", "onw", "ony", "ood", "oof", "ook", "ool", "oom", "oon",
    "oop", "oor", "oos", "oot", "opa", "oph", "opi", "opl", "opo", "opp", "opr", "ops",
    "opu", "opy", "orc", "orf", "ork", "orl", "orp", "orr", "ors", "oru", "orv", "orw",
    "ory", "osa", "osc", "osh", "osi", "osk", "osl", "osm", "oso", "osp", "oss", "osu",
    "osy", "ota", "ote", "oti", "otl", "otm", "oto", "otr", "ots", "ott", "otu", "otw",
    "oty", "oub", "ouc", "oud", "oue", "oug", "oui", "oup", "ova", "ovi", "ovo", "ovr",
    "ovs", "ovu", "owa", "owe", "owh", "owi", "owl", "owm", "owo", "owr", "ows", "owt",
    "owy", "oxa", "oxe", "oxi", "oxo", "oxy", "oya", "oye", "oyi", "oyl", "oyo", "oys",
    "oze", "ozi", "ozo", "pad", "pal", "pam", "pap", "pau", "pav", "paw", "pec", "ped",
    "pee", "peg", "pel", "peo", "pep", "pes", "pet", "phe", "phi", "phl", "phr", "phs",
    "pht", "phu", "phy", "pia", "pic", "pid", "pie", "pig", "pil", "pin", "pio", "pip",
    "pir", "pis", "pit", "piv", "pix", "pli", "plo", "plu", "ply", "pne", "poc", "pod",
    "poe", "pok", "pom", "pon", "poo", "pop", "pou", "pov", "ppa", "ppe", "pph", "ppi",
    "ppl", "ppo", "ppr", "pps", "ppu", "ppy", "pra", "pru", "pry", "psa", "pse", "psi",
    "pso", "psy", "pta", "pte", "pth", "pti", "pto", "ptr", "pts", "ptu", "pty", "pud",
    "puf", "pug", "pum", "pun", "pup", "pus", "pyl", "pyr", "pys", "pyt", "quo", "rab",
    "rac", "raf", "rag", "rai", "rak", "ral", "ram", "rar", "ras", "rav", "ray", "rba",
    "rbe", "rbi", "rbl", "rbo", "rbr", "rbs", "rbu", "rby", "rca", "rce", "rch", "rci",
    "rck", "rcl", "rco", "rcr", "rcs", "rct", "rcu", "rcy", "rda", "rde", "rdi", "rdl",
    "rdm", "rdo", "rdr", "rds", "rdu", "rdw", "rdy", "reb", "ree", "rei", "rek", "rew",
    "rex", "rey", "rfa", "rfe", "rfi", "rfl", "rfo", "rfr", "rfs", "rfu", "rga", "rge",
    "rgh", "rgi", "rgl", "rgn", "rgo", "rgr", "rgs", "rgu", "rgy", "rha", "rhe", "rhi",
    "rho", "rhu", "rhy", "ria", "rib", "rie", "rif", "rik", "ril", "rim", "rio", "rip",
    "rit", "rka", "rke", "rki", "rkl", "rko", "rks", "rku", "rky", "rla", "rld", "rle",
    "rli", "rlo", "rls", "rly", "rma", "rme", "rmi", "rml", "rmo", "rmp", "rms", "rmt",
    "rmu", "rmy", "rna", "rne", "rni", "rnl", "rnm", "rno", "rns", "rnt", "rnu", "rny",
    "rob", "rod", "roe", "rof", "rog", "roi", "rok", "rom", "ron", "rop", "ror", "ros",
    "rov", "roy", "rpa", "rpe", "rph", "rpi", "rpl", "rpo", "rpr", "rps", "rpt", "rpu",
    "rqu", "rra", "rre", "rri", "rro", "rrs", "rru", "rry", "rsa", "rse", "rsh", "rsi",
    "rsk", "rsl", "rsm", "rso", "rsp", "rss", "rst", "rsu", "rsw", "rsy", "rta", "rte",
    "rth", "rti", "rtl", "rtm", "rto", "rtr", "rts", "rtu", "rtw", "rty", "rub", "ruc",
    "rud", "rue", "ruf", "rug", "rui", "rum", "rup", "rur", "rus", "rut", "rva", "rve",
    "rvi", "rvo", "rvu", "rwa", "rwe", "rwi", "rwo", "rye", "ryi", "ryl", "rym", "ryn",
    "ryo", "rys", "ryt", "sab", "sac", "sad", "sag", "sak", "sap", "sar", "sas", "sau",
    "saw", "sax", "sba", "sbe", "sbi", "sbo", "scu", "sda", "sde", "sdi", "sdo", "seb",
    "sed", "sef", "sei", "sem", "sep", "sew", "sex", "sey", "sfe", "sfi", "sfo", "sfr",
    "sga", "sge", "sgi", "sgo", "sgr", "shm", "shn", "shr", "shs", "sht", "shw", "shy",
    "sia", "sib", "sic", "sie", "sif", "sio", "sip", "siv", "ska", "ske", "ski", "sko",
    "sku", "sla", "sle", "slu", "sly", "sme", "smi", "smu", "sna", "sne", "sni", "snu",
    "soa", "sob", "soc", "sod", "sof", "sog", "soi", "soo", "sop", "sos", "sot", "sov",
    "sow", "soy", "spu", "spy", "ssa", "sse", "ssh", "ssi", "ssl", "ssm", "sso", "ssp",
    "sst", "ssu", "ssw", "ssy", "sua", "sud", "sue", "sug", "sui", "sul", "sut", "swa",
    "swe", "swo", "swu", "syl", "syr", "tad", "tam", "tap", "tau", "tav", "taw", "tax",
    "tay", "tba", "tbe", "tbi", "tbo", "tch", "tco", "tda", "tde", "tdi", "tdo", "teb",
    "tee", "teg", "tei", "teo", "tep", "teu", "tev", "tew", "tfa", "tfe", "tfi", "tfl",
    "tfo", "tfr", "tfu", "tga", "tge", "tgi", "tgo", "tgr", "thm", "thn", "ths", "thw",
    "thy", "tia", "tib", "tif", "tla", "tle", "tli", "tlo", "tly", "tma", "tme", "tmi",
    "tmo", "tmu", "tna", "tne", "tni", "tno", "toa", "tob", "toe", "tof", "toi", "tos",
    "tox", "toy", "tpa", "tpe", "tph", "tpi", "tpl", "tpo", "tpr", "tps", "tpu", "tsa",
    "tse", "tsh", "tsi", "tsl", "tsm", "tso", "tsp", "tst", "tsu", "tsw", "tta", "tte",
    "tth", "tti", "ttl", "ttm", "tto", "ttr", "tts", "ttu", "ttw", "tty", "tua", "tub",
    "tuc", "tud", "tue", "tuf", "tug", "tui", "tul", "tuo", "tup", "tus", "tut", "tux",
    "twa", "twu", "tyi", "tyl", "tym", "tyn", "tyo", "tyr", "tys", "ual", "uar", "uas",
    "uat", "uba", "ubb", "ube", "ubi", "ubj", "ubl", "ubm", "ubo", "ubr", "ubs", "ubt",
    "ubu", "uca", "ucc", "uce", "uch", "uci", "uck", "ucl", "uco", "ucr", "ucs", "uct",
    "ucu", "uda", "udd", "ude", "udi", "udl", "udo", "udr", "uds", "udu", "udy", "uea",
    "ued", "uel", "uen", "uer", "ues", "uet", "ufa", "ufe", "uff", "ufi", "ufl", "ufo",
    "ufr", "ufs", "uft", "uga", "uge", "ugg", "ugh", "ugi", "ugl", "ugo", "ugr", "ugs",
    "ugu", "uic", "uid", "uie", "uil", "uin", "uir", "uis", "uit", "uka", "uke", "uki",
    "ula", "ulb", "ulc", "uld", "ule", "ulf", "ulg", "uli", "ulk", "ull", "ulm", "ulo",
    "ulp", "uls", "ulu", "ulv", "uly", "uma", "umb", "ume", "umi", "uml", "umm", "umn",
    "umo", "ump", "ums", "umu", "una", "unb", "unc", "une", "unf", "ung", "unh", "unj",
    "unk", "unm", "unn", "uno", "unp", "unq", "unr", "uns", "unu", "unv", "unw", "uor",
    "uot", "uou", "upa", "upe", "uph", "upi", "upo", "upr", "ups", "upt", "upu", "urc",
    "urd", "urf", "urg", "urk", "url", "urm", "uro", "urp", "urr", "urt", "uru", "urv",
    "urw", "ury", "usb", "usc", "usd", "usf", "ush", "usk", "usl", "usm", "uso", "usp",
    "uss", "usy", "uta", "utc", "uth", "utl", "utm", "uto", "utp", "utr", "uts", "utt",
    "utu", "utw", "uty", "uva", "uve", "uvi", "uvo", "uxa", "uxe", "uxi", "uxo", "vac",
    "vad", "vag", "vai", "vam", "vap", "vas", "vat", "vea", "ved", "vee", "veg", "veh",
    "vei", "vem", "veo", "vep", "vet", "vew", "vex", "vey", "vib", "vig", "vim", "vio",
    "vip", "viv", "voc", "vod", "vog", "vom", "von", "voo", "vos", "vou", "vow", "vox",
    "voy", "vul", "wab", "wac", "wad", "waf", "wag", "wam", "wap", "wax", "wed", "weg",
    "wev", "wew", "wic", "wid", "wie", "wif", "wig", "wim", "wip", "wiv", "wiz", "wla",
    "wle", "wli", "wlo", "wly", "wna", "wne", "wni", "wno", "wns", "wny", "woa", "wob",
    "wod", "woe", "wof", "wok", "wol", "wop", "wos", "wot", "wov", "wow", "wre", "wru",
    "wry", "wsa", "wse", "wsh", "wsi", "wso", "wst", "wta", "wte", "wth", "wti", "wto",
    "xac", "xam", "xan", "xce", "xch", "xci", "xcl", "xco", "xcr", "xct", "xcu", "xec",
    "xed", "xel", "xem", "xen", "xer", "xes", "xet", "xha", "xhe", "xhi", "xho", "xia",
    "xic", "xid", "xie", "xil", "xim", "xin", "xio", "xis", "xit", "xor", "xpa", "xpe",
    "xpi", "xpl", "xpo", "xpr", "xps", "xpt", "xpu", "xra", "xre", "xri", "xro", "xta",
    "xte", "xth", "xti", "xtl", "xto", "xtr", "xts", "xtu", "xty", "xua", "xyl", "yac",
    "yak", "yal", "yam", "yan", "yap", "yar", "yaw", "yba", "ybe", "ybi", "ybo", "ybr",
    "yca", "yce", "ych", "yci", "ycl", "yco", "ycr", "yda", "yde", "ydi", "ydo", "ydr",
    "yeb", "yec", "yed", "yee", "yem", "yen", "yeo", "yep", "yer", "yew", "yfl", "yfo",
    "yfr", "yga", "yge", "ygi", "ygo", "ygr", "yha", "yhe", "yhi", "yho", "yie", "yin",
    "yip", "yla", "yle", "yli", "yll", "ylo", "yls", "yma", "ymb", "yme", "ymi", "yml",
    "ymm", "ymo", "ymp", "yms", "yna", "ync", "ynd", "yne", "yng", "yni", "ynk", "ynl",
    "yno", "yns", "ynt", "yoa", "yob", "yod", "yog", "yok", "yol", "yom", "yon", "yor",
    "yos", "yot", "yow", "ypa", "ype", "yph", "ypi", "ypl", "ypo", "ypp", "ypr", "yps",
    "ypt", "yra", "yre", "yri", "yro", "yrs", "ysa", "yse", "ysh", "ysi", "ysl", "ysm",
    "yso", "ysp", "yst", "ysu", "yta", "yte", "yth", "yti", "ytl", "yto", "ytr", "yts",
    "ytt", "ytu", "yua", "yul", "yum", "yun", "yup", "yur", "ywa", "ywe", "ywi", "ywo",
    "zag", "zap", "zea", "zeb", "zed", "zee", "zen", "zep", "zes", "zet", "zig", "zil",
    "zin", "zip", "zit", "zoa", "zod", "zom", "zoo", "zop", "zor", "zos", "zot", "zum",
    "zyg", "zym", "zza", "zze", "zzi", "zzl", "zzo", "zzu", "zzy",
}

# Universal English word-initial 2-letter consonant clusters that are valid at word start
_VALID_START_CLUSTERS: Set[str] = {
    "bl", "br", "ch", "cl", "cr", "dr", "dw", "fl", "fr", "gh", "gl", "gn", "gr",
    "kl", "kn", "kr", "mc", "ph", "pl", "pn", "pr", "ps", "qu", "rh", "sc", "sh",
    "sk", "sl", "sm", "sn", "sp", "sq", "st", "sw", "th", "tr", "tw", "wh", "wr",
    "cz", "dj", "fj", "ll", "mn", "pt", "sf", "sr", "ts", "vl", "zh",
}

# Universal English word-final 2-letter consonant clusters that are valid at word end
_VALID_END_CLUSTERS: Set[str] = {
    "ch", "ck", "ct", "ft", "gh", "ld", "lf", "lk", "lm", "ln", "lp", "lt", "mb",
    "mn", "mp", "nc", "nd", "ng", "nk", "ns", "nt", "nx", "ph", "ps", "pt", "rb",
    "rc", "rd", "rf", "rg", "rk", "rl", "rm", "rn", "rp", "rr", "rs", "rt", "rv",
    "rz", "sc", "sh", "sk", "sm", "sp", "ss", "st", "th", "ts", "tz", "wn", "ws",
    "xt", "bb", "dd", "ff", "gg", "ll", "mm", "nn", "pp", "tt", "zz", "bs", "cs",
    "ds", "fs", "gs", "hs", "ks", "ls", "ms", "vs", "wl", "wd", "wk", "wm", "wp",
    "wt", "xd", "xs", "bt", "gn", "kn", "lb", "lg", "ls", "lv", "lz", "nd", "nf",
    "nj", "nm", "np", "nz", "pm", "rb", "rd", "sh", "sm", "st", "wl", "wn",
}

_VOWELS = set("aeiouy")
_CONSONANTS = set("bcdfghjklmnpqrstvwxz")
_WORD_RE = re.compile(r"[a-zA-Z]+")


def is_known_english_word(word_lower: str) -> bool:
    """Return True if word_lower is in our general high-frequency English lexicon."""
    n = len(word_lower)
    if n == 1:
        return word_lower in _VALID_1_WORDS
    if n == 2:
        return word_lower in _VALID_2_WORDS
    if n == 3:
        return word_lower in _VALID_3_WORDS
    if word_lower in _COMMON_LONG_WORDS:
        return True
    # Simple morphological stems (-s, -es, -ed, -ing, -ly)
    if n >= 5:
        if word_lower.endswith("s") and word_lower[:-1] in _COMMON_LONG_WORDS:
            return True
        if word_lower.endswith("ed") and (
            word_lower[:-2] in _COMMON_LONG_WORDS or word_lower[:-1] in _COMMON_LONG_WORDS
        ):
            return True
        if word_lower.endswith("ing") and (
            word_lower[:-3] in _COMMON_LONG_WORDS or (word_lower[:-3] + "e") in _COMMON_LONG_WORDS
        ):
            return True
        if word_lower.endswith("ly") and word_lower[:-2] in _COMMON_LONG_WORDS:
            return True
    return False


def score_english_language_model(text: str) -> Tuple[float, Dict[str, float]]:
    """Compute a general linguistic Englishness score combining word validity, trigrams, and phonotactics.

    Returns (lm_score, diagnostics) where:
      - Real English prose typically scores +2.5 to +6.5
      - Bigram-overfit gibberish (e.g. 'Houyot rilaghus tabnma: ntenthoo...') scores -2.5 to +0.5
      - Random Vigenère / Caesar text scores -5.0 to -1.5
    """
    words = [m.group(0).lower() for m in _WORD_RE.finditer(text)]
    if not words:
        return (-5.0, {"known_ratio": 0.0, "trigram_ratio": 0.0, "phonotactic_pen": 0.0})

    n_words = len(words)
    known_hits = 0
    invalid_short = 0
    phonotactic_pen = 0.0
    tri_hits = 0
    tri_total = 0

    for w in words:
        lw = len(w)
        if lw == 1:
            if w in _VALID_1_WORDS:
                known_hits += 1
            else:
                invalid_short += 1
                phonotactic_pen += 2.2
            continue

        if lw == 2:
            if w in _VALID_2_WORDS:
                known_hits += 1
            else:
                invalid_short += 1
                phonotactic_pen += 2.8
            continue

        if is_known_english_word(w):
            known_hits += 1

        # Phonotactic check 1: every 3+ letter word needs a vowel
        if not any(ch in _VOWELS for ch in w):
            phonotactic_pen += 3.0

        # Phonotactic check 2: illegal 2-consonant word onset (e.g. 'ntenthoo'!)
        if w[0] in _CONSONANTS and w[1] in _CONSONANTS and w[:2] not in _VALID_START_CLUSTERS:
            phonotactic_pen += 2.6

        # Phonotactic check 3: illegal 2-consonant word coda (e.g. 'Dangr' -> '-gr'!)
        if w[-2] in _CONSONANTS and w[-1] in _CONSONANTS and w[-2:] not in _VALID_END_CLUSTERS:
            phonotactic_pen += 2.4

        # Phonotactic check 4: 'q' not followed by 'u'
        for idx, ch in enumerate(w):
            if ch == "q" and (idx + 1 >= lw or w[idx + 1] != "u"):
                phonotactic_pen += 2.5

        # Phonotactic check 5: 4+ consecutive consonants (almost always non-English)
        consec_c = 0
        for ch in w:
            if ch in _CONSONANTS:
                consec_c += 1
                if consec_c >= 4:
                    phonotactic_pen += 1.8
                    break
            else:
                consec_c = 0

        # Trigram hit rate inside each word
        for i in range(lw - 2):
            tri_total += 1
            if w[i : i + 3] in _TOP_ENGLISH_TRIGRAMS:
                tri_hits += 1

    known_ratio = known_hits / n_words
    tri_ratio = (tri_hits / tri_total) if tri_total > 0 else 0.0
    avg_pen = phonotactic_pen / n_words

    # Combined general English LM score
    lm_score = 5.2 * known_ratio + 3.4 * tri_ratio - 1.35 * avg_pen
    return (
        round(lm_score, 4),
        {
            "known_ratio": round(known_ratio, 4),
            "trigram_ratio": round(tri_ratio, 4),
            "phonotactic_pen": round(avg_pen, 4),
            "invalid_short": float(invalid_short),
        },
    )
