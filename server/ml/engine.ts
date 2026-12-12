import {
  DATASET_METADATA,
  EMAIL_DATASET,
  MESSAGE_DATASET,
  URL_DATASET,
  type LabeledTextSample,
  type LabeledUrlSample,
} from './datasets.ts';
import { parseAndValidateUrl } from '../../src/utils/urlParser.ts';
import type {
  ExplainableReport,
  FeatureAttribution,
  ModelEvaluationMetrics,
  ThreatClassification,
  TlsCertificateSummary,
} from '../../src/types/phishnet.ts';

export type TlsInspectorFn = (hostname: string, httpsEnabled: boolean) => Promise<TlsCertificateSummary>;

const defaultPassiveTlsInspector: TlsInspectorFn = async (_hostname, httpsEnabled) => ({
  checked: false,
  httpsEnabled,
  valid: httpsEnabled ? null : false,
  issuer: null,
  subject: null,
  validFrom: null,
  validTo: null,
  daysRemaining: null,
  note: httpsEnabled
    ? 'HTTPS scheme verified locally; structural & lexical phishing heuristics evaluated without active outbound socket requests.'
    : 'URL uses unencrypted HTTP rather than HTTPS; no TLS certificate is negotiated.',
});

// Deterministic PRNG for reproducible stratified train/test splits (zero data leakage)
function mulberry32(seed: number): () => number {
  let a = seed;
  return () => {
    a |= 0;
    a = (a + 0x6d2b79f5) | 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

function stratifiedSplit<T extends { label: 0 | 1 }>(data: T[], testRatio = 0.2, seed = 42): { train: T[]; test: T[] } {
  const rng = mulberry32(seed);
  const pos = data.filter((d) => d.label === 1);
  const neg = data.filter((d) => d.label === 0);

  const shuffle = (arr: T[]) => {
    const copy = [...arr];
    for (let i = copy.length - 1; i > 0; i--) {
      const j = Math.floor(rng() * (i + 1));
      [copy[i], copy[j]] = [copy[j], copy[i]];
    }
    return copy;
  };

  const posShuffled = shuffle(pos);
  const negShuffled = shuffle(neg);
  const posTestCount = Math.max(1, Math.round(posShuffled.length * testRatio));
  const negTestCount = Math.max(1, Math.round(negShuffled.length * testRatio));

  const test = [...posShuffled.slice(0, posTestCount), ...negShuffled.slice(0, negTestCount)];
  const train = [...posShuffled.slice(posTestCount), ...negShuffled.slice(negTestCount)];
  return { train: shuffle(train), test: shuffle(test) };
}

const STOP_WORDS = new Set([
  'the', 'a', 'an', 'and', 'or', 'is', 'are', 'was', 'were', 'be', 'been', 'being',
  'in', 'on', 'at', 'to', 'for', 'of', 'with', 'by', 'from', 'as', 'that', 'this',
  'it', 'its', 'if', 'we', 'our', 'you', 'your', 'they', 'their', 'has', 'have', 'had',
  'do', 'does', 'did', 'will', 'would', 'can', 'could', 'should', 'may', 'might',
  'not', 'no', 'so', 'but', 'all', 'any', 'more', 'than', 'up', 'out', 'about',
]);

function tokenizeText(text: string): string[] {
  const cleaned = text
    .toLowerCase()
    .replace(/https?:\/\/[^\s]+/g, ' url_link_token ')
    .replace(/\b\d{1,3}(?:\.\d{1,3}){3}\b/g, ' ip_address_token ')
    .replace(/[$€£¥]\s?\d+(?:[.,]\d+)?/g, ' currency_amount_token ')
    .replace(/[^a-z0-9_]+/g, ' ')
    .trim();

  const words = cleaned.split(/\s+/).filter((w) => w.length >= 2 && !STOP_WORDS.has(w));
  const tokens: string[] = [...words];
  for (let i = 0; i < words.length - 1; i++) {
    tokens.push(`${words[i]}_${words[i + 1]}`);
  }
  return tokens;
}

class TfidfVectorizer {
  private vocab = new Map<string, number>();
  private idf: number[] = [];
  public featureNames: string[] = [];

  fit(documents: string[], maxFeatures = 220): void {
    const df = new Map<string, number>();
    const totalDocs = documents.length;

    for (const doc of documents) {
      const uniqueTokens = new Set(tokenizeText(doc));
      for (const token of uniqueTokens) {
        df.set(token, (df.get(token) || 0) + 1);
      }
    }

    const sorted = Array.from(df.entries())
      .filter(([, count]) => count >= 2)
      .sort((a, b) => b[1] - a[1])
      .slice(0, maxFeatures);

    this.vocab.clear();
    this.featureNames = [];
    this.idf = [];

    sorted.forEach(([token, count], idx) => {
      this.vocab.set(token, idx);
      this.featureNames.push(token);
      this.idf.push(Math.log((1 + totalDocs) / (1 + count)) + 1);
    });
  }

  transformSingle(doc: string): number[] {
    const vec = new Array<number>(this.featureNames.length).fill(0);
    const tokens = tokenizeText(doc);
    const counts = new Map<number, number>();
    for (const token of tokens) {
      const idx = this.vocab.get(token);
      if (idx !== undefined) {
        counts.set(idx, (counts.get(idx) || 0) + 1);
      }
    }

    let normSq = 0;
    for (const [idx, count] of counts.entries()) {
      const tf = 1 + Math.log(count);
      const val = tf * this.idf[idx];
      vec[idx] = val;
      normSq += val * val;
    }

    const norm = Math.sqrt(normSq);
    if (norm > 0) {
      for (let i = 0; i < vec.length; i++) {
        vec[i] /= norm;
      }
    }
    return vec;
  }

  inspectDocument(doc: string, lrWeights: number[]): Array<{
    token: string;
    tf: number;
    idf: number;
    tfidfScore: number;
    lrWeight: number;
    contribution: number;
    direction: 'phishing' | 'safe' | 'neutral';
  }> {
    const tokens = tokenizeText(doc);
    const counts = new Map<number, number>();
    for (const token of tokens) {
      const idx = this.vocab.get(token);
      if (idx !== undefined) {
        counts.set(idx, (counts.get(idx) || 0) + 1);
      }
    }

    const items: Array<{
      token: string;
      tf: number;
      idf: number;
      tfidfScore: number;
      lrWeight: number;
      contribution: number;
      direction: 'phishing' | 'safe' | 'neutral';
    }> = [];

    let normSq = 0;
    const rawVals = new Map<number, { tf: number; rawVal: number }>();
    for (const [idx, count] of counts.entries()) {
      const tf = 1 + Math.log(count);
      const rawVal = tf * this.idf[idx];
      rawVals.set(idx, { tf, rawVal });
      normSq += rawVal * rawVal;
    }
    const norm = Math.sqrt(normSq) || 1;

    for (const [idx, info] of rawVals.entries()) {
      const tfidfScore = info.rawVal / norm;
      const lrWeight = lrWeights[idx] ?? 0;
      const contribution = lrWeight * tfidfScore;
      items.push({
        token: this.featureNames[idx].replace(/_/g, ' '),
        tf: Number(info.tf.toFixed(3)),
        idf: Number(this.idf[idx].toFixed(3)),
        tfidfScore: Number(tfidfScore.toFixed(3)),
        lrWeight: Number(lrWeight.toFixed(3)),
        contribution: Number((contribution * 10).toFixed(2)),
        direction: contribution > 0.01 ? 'phishing' : contribution < -0.01 ? 'safe' : 'neutral',
      });
    }

    return items.sort((a, b) => Math.abs(b.contribution) - Math.abs(a.contribution)).slice(0, 12);
  }

  transform(docs: string[]): number[][] {
    return docs.map((d) => this.transformSingle(d));
  }
}

function sigmoid(z: number): number {
  if (z > 30) return 1;
  if (z < -30) return 0;
  return 1 / (1 + Math.exp(-z));
}

class LogisticRegressionClassifier {
  public weights: number[] = [];
  public bias = 0;

  fit(X: number[][], y: Array<0 | 1>, epochs = 260, lr = 0.75, l2 = 0.008): void {
    const numFeatures = X[0]?.length || 0;
    this.weights = new Array<number>(numFeatures).fill(0);
    this.bias = 0;
    const n = X.length;
    if (n === 0 || numFeatures === 0) return;

    for (let epoch = 0; epoch < epochs; epoch++) {
      const gradW = new Array<number>(numFeatures).fill(0);
      let gradB = 0;

      for (let i = 0; i < n; i++) {
        let z = this.bias;
        const row = X[i];
        for (let j = 0; j < numFeatures; j++) {
          if (row[j] !== 0) z += this.weights[j] * row[j];
        }
        const pred = sigmoid(z);
        const err = pred - y[i];
        gradB += err;
        for (let j = 0; j < numFeatures; j++) {
          if (row[j] !== 0) gradW[j] += err * row[j];
        }
      }

      this.bias -= lr * (gradB / n);
      for (let j = 0; j < numFeatures; j++) {
        this.weights[j] -= lr * (gradW[j] / n + l2 * this.weights[j]);
      }
    }
  }

  predictProba(x: number[]): number {
    let z = this.bias;
    for (let j = 0; j < this.weights.length; j++) {
      if (x[j] !== 0) z += this.weights[j] * x[j];
    }
    return sigmoid(z);
  }

  explain(x: number[], featureNames: string[], topK = 6): Array<{ feature: string; contribution: number }> {
    const contribs: Array<{ feature: string; contribution: number }> = [];
    for (let j = 0; j < this.weights.length; j++) {
      if (x[j] !== 0) {
        const contribution = this.weights[j] * x[j];
        if (Math.abs(contribution) > 0.01) {
          contribs.push({ feature: featureNames[j], contribution });
        }
      }
    }
    return contribs.sort((a, b) => Math.abs(b.contribution) - Math.abs(a.contribution)).slice(0, topK);
  }
}

// Decision Tree & Random Forest for structural + numeric features
interface TreeNode {
  leaf: boolean;
  prob?: number;
  featureIdx?: number;
  threshold?: number;
  left?: TreeNode;
  right?: TreeNode;
}

function giniImpurity(labels: number[]): number {
  if (labels.length === 0) return 0;
  let ones = 0;
  for (const l of labels) if (l === 1) ones++;
  const p1 = ones / labels.length;
  const p0 = 1 - p1;
  return 1 - (p1 * p1 + p0 * p0);
}

class DecisionTree {
  private root: TreeNode = { leaf: true, prob: 0.5 };
  public featureImportances: number[] = [];

  fit(X: number[][], y: Array<0 | 1>, maxDepth = 5, minSamplesSplit = 3, rng: () => number): void {
    const numFeatures = X[0]?.length || 0;
    this.featureImportances = new Array<number>(numFeatures).fill(0);
    this.root = this.build(X, y, 0, maxDepth, minSamplesSplit, numFeatures, rng);
    const total = this.featureImportances.reduce((acc, v) => acc + v, 0);
    if (total > 0) {
      this.featureImportances = this.featureImportances.map((v) => v / total);
    }
  }

  private build(
    X: number[][],
    y: Array<0 | 1>,
    depth: number,
    maxDepth: number,
    minSamplesSplit: number,
    numFeatures: number,
    rng: () => number
  ): TreeNode {
    const n = y.length;
    const ones = y.reduce((acc: number, v) => acc + v, 0);
    const prob = n > 0 ? ones / n : 0.5;

    if (depth >= maxDepth || n < minSamplesSplit || ones === 0 || ones === n) {
      return { leaf: true, prob };
    }

    const parentGini = giniImpurity(y);
    const mFeatures = Math.max(1, Math.floor(Math.sqrt(numFeatures)));
    const candidateIndices: number[] = [];
    const pool = Array.from({ length: numFeatures }, (_, i) => i);
    for (let i = 0; i < mFeatures && pool.length > 0; i++) {
      const pick = Math.floor(rng() * pool.length);
      candidateIndices.push(pool.splice(pick, 1)[0]);
    }

    let bestGain = 0;
    let bestFeat = -1;
    let bestThresh = 0;
    let bestLeftIdx: number[] = [];
    let bestRightIdx: number[] = [];

    for (const fIdx of candidateIndices) {
      const vals = Array.from(new Set(X.map((row) => row[fIdx]))).sort((a, b) => a - b);
      for (let t = 0; t < vals.length - 1; t++) {
        const thresh = (vals[t] + vals[t + 1]) / 2;
        const leftIdx: number[] = [];
        const rightIdx: number[] = [];
        for (let i = 0; i < n; i++) {
          if (X[i][fIdx] <= thresh) leftIdx.push(i);
          else rightIdx.push(i);
        }
        if (leftIdx.length === 0 || rightIdx.length === 0) continue;

        const leftLabels = leftIdx.map((idx) => y[idx]);
        const rightLabels = rightIdx.map((idx) => y[idx]);
        const weightedGini =
          (leftIdx.length / n) * giniImpurity(leftLabels) +
          (rightIdx.length / n) * giniImpurity(rightLabels);
        const gain = parentGini - weightedGini;

        if (gain > bestGain) {
          bestGain = gain;
          bestFeat = fIdx;
          bestThresh = thresh;
          bestLeftIdx = leftIdx;
          bestRightIdx = rightIdx;
        }
      }
    }

    if (bestFeat === -1 || bestGain <= 1e-6) {
      return { leaf: true, prob };
    }

    this.featureImportances[bestFeat] += bestGain * n;

    return {
      leaf: false,
      featureIdx: bestFeat,
      threshold: bestThresh,
      left: this.build(
        bestLeftIdx.map((i) => X[i]),
        bestLeftIdx.map((i) => y[i]),
        depth + 1,
        maxDepth,
        minSamplesSplit,
        numFeatures,
        rng
      ),
      right: this.build(
        bestRightIdx.map((i) => X[i]),
        bestRightIdx.map((i) => y[i]),
        depth + 1,
        maxDepth,
        minSamplesSplit,
        numFeatures,
        rng
      ),
    };
  }

  predictProba(x: number[]): number {
    let node = this.root;
    while (!node.leaf && node.featureIdx !== undefined && node.threshold !== undefined) {
      node = x[node.featureIdx] <= node.threshold ? node.left! : node.right!;
    }
    return node.prob ?? 0.5;
  }
}

class RandomForestClassifier {
  private trees: DecisionTree[] = [];
  public importances: number[] = [];

  fit(X: number[][], y: Array<0 | 1>, numTrees = 15, seed = 42): void {
    const rng = mulberry32(seed);
    const n = X.length;
    const numFeatures = X[0]?.length || 0;
    this.trees = [];
    this.importances = new Array<number>(numFeatures).fill(0);
    if (n === 0 || numFeatures === 0) return;

    for (let t = 0; t < numTrees; t++) {
      const sampleX: number[][] = [];
      const sampleY: Array<0 | 1> = [];
      for (let i = 0; i < n; i++) {
        const idx = Math.floor(rng() * n);
        sampleX.push(X[idx]);
        sampleY.push(y[idx]);
      }
      const tree = new DecisionTree();
      tree.fit(sampleX, sampleY, 5, 3, rng);
      this.trees.push(tree);
      for (let f = 0; f < numFeatures; f++) {
        this.importances[f] += tree.featureImportances[f] / numTrees;
      }
    }
  }

  predictProba(x: number[]): number {
    if (this.trees.length === 0) return 0.5;
    let sum = 0;
    for (const tree of this.trees) {
      sum += tree.predictProba(x);
    }
    return sum / this.trees.length;
  }
}

function computeEvaluation(
  yTrue: Array<0 | 1>,
  yProbs: number[],
  threshold = 0.5
): {
  accuracy: number;
  precision: number;
  recall: number;
  f1Score: number;
  confusionMatrix: { tp: number; fp: number; tn: number; fn: number };
} {
  let tp = 0;
  let fp = 0;
  let tn = 0;
  let fn = 0;

  for (let i = 0; i < yTrue.length; i++) {
    const pred: 0 | 1 = yProbs[i] >= threshold ? 1 : 0;
    if (yTrue[i] === 1 && pred === 1) tp++;
    else if (yTrue[i] === 0 && pred === 1) fp++;
    else if (yTrue[i] === 0 && pred === 0) tn++;
    else fn++;
  }

  const total = Math.max(1, yTrue.length);
  const accuracy = (tp + tn) / total;
  const precision = tp + fp > 0 ? tp / (tp + fp) : 0;
  const recall = tp + fn > 0 ? tp / (tp + fn) : 0;
  const f1Score = precision + recall > 0 ? (2 * precision * recall) / (precision + recall) : 0;

  return {
    accuracy: Number((accuracy * 100).toFixed(1)),
    precision: Number((precision * 100).toFixed(1)),
    recall: Number((recall * 100).toFixed(1)),
    f1Score: Number((f1Score * 100).toFixed(1)),
    confusionMatrix: { tp, fp, tn, fn },
  };
}

// Domain-specific structural feature extractors
const SUSPICIOUS_TLDS = [
  '.xyz', '.top', '.tk', '.ml', '.ga', '.cf', '.gq', '.cc', '.buzz', '.info', '.work',
  '.click', '.link', '.cfd', '.sbs', '.icu', '.vip', '.shop', '.online', '.site',
  '.club', '.rest', '.bid', '.loan', '.win', '.cam', '.monster', '.cyou', '.quest',
  '.ru', '.su',
];

const URL_SHORTENERS = new Set([
  'bit.ly', 'tinyurl.com', 't.co', 'goo.gl', 'ow.ly', 'is.gd', 'buff.ly',
  'rb.gy', 'cutt.ly', 'shorturl.at', 'rebrand.ly', 't.ly', 'tiny.cc', 'lnkd.in',
]);

const OFFICIAL_BRAND_DOMAINS: Record<string, string[]> = {
  paypal: ['paypal.com'],
  microsoft: ['microsoft.com', 'microsoftonline.com', 'live.com', 'outlook.com', 'office.com', 'azure.com', 'msn.com'],
  apple: ['apple.com', 'icloud.com'],
  amazon: ['amazon.com', 'amazonaws.com'],
  google: ['google.com', 'googleapis.com', 'googleusercontent.com', 'withgoogle.com'],
  chase: ['chase.com'],
  fedex: ['fedex.com'],
  dhl: ['dhl.com'],
  netflix: ['netflix.com'],
  binance: ['binance.com'],
  coinbase: ['coinbase.com'],
  github: ['github.com', 'github.io', 'githubusercontent.com'],
  dropbox: ['dropbox.com'],
  docusign: ['docusign.com', 'docusign.net'],
  facebook: ['facebook.com', 'fb.com', 'meta.com'],
  instagram: ['instagram.com'],
  wellsfargo: ['wellsfargo.com'],
  irs: ['irs.gov'],
  usps: ['usps.com'],
  bankofamerica: ['bankofamerica.com'],
  linkedin: ['linkedin.com'],
  zoom: ['zoom.us', 'zoom.com'],
  stripe: ['stripe.com'],
  venmo: ['venmo.com'],
  spotify: ['spotify.com'],
  adobe: ['adobe.com', 'adobesign.com'],
  whatsapp: ['whatsapp.com'],
  citibank: ['citi.com', 'citibank.com'],
  steam: ['steampowered.com', 'steamcommunity.com'],
};

const KNOWN_BRANDS = Object.keys(OFFICIAL_BRAND_DOMAINS);

const TYPOSQUAT_EXACT_ALIASES: Record<string, string[]> = {
  paypal: ['paypai', 'paypa1', 'paypl', 'pypal', 'peypal'],
  microsoft: ['microsft', 'mircosoft', 'microsfot', 'micr0soft', 'office365'],
  apple: ['app1e', 'aple', 'appleid'],
  amazon: ['arnazon', 'amazn', 'amaz0n'],
  google: ['g00gle', 'goog1e', 'googel', 'gogle'],
  github: ['glthub', 'githb', 'g1thub'],
  netflix: ['netflx', 'netf1ix', 'netfiix'],
  linkedin: ['linkedln', 'l1nkedin', 'linkdin'],
  facebook: ['facebok', 'facbook', 'faceb00k'],
  binance: ['binanc3', 'b1nance'],
  coinbase: ['c0inbase', 'coinbse'],
  dropbox: ['dr0pbox', 'dropbx'],
  docusign: ['d0cusign', 'docusgn'],
  wellsfargo: ['wellsfarg0', 'welsfargo'],
  bankofamerica: ['bankofamerlca', 'bofa'],
};

const SAFE_COMMON_TOKENS = new Set([
  'apply', 'stream', 'phase', 'shapes', 'cloud', 'stripes', 'oracle',
  'first', 'thirst', 'chairs', 'affairs', 'irs',
]);

const URL_SUSPICIOUS_KEYWORDS = [
  'login', 'signin', 'sign-in', 'logon', 'verify', 'verification', 'update',
  'secure', 'security', 'account', 'billing', 'confirm', 'unlock', 'auth',
  'authenticate', 'oauth', 'password', 'passwd', 'wallet', 'seed', 'otp', 'pin',
  'appeal', 'suspended', 'suspend', 'portal', 'support', 'helpdesk', 'sso',
  'webmail', 'claim', 'reward', 'prize', 'refund', 'invoice', 'payment', 'pay',
  'token', 'session', 'reset', 'recover', 'recovery', 'mfa', '2fa', 'kyc',
  'payroll', 'bonus', 'validate', 'validation', 'urgent', 'dispute', 'restore',
  'expire', 'expired', 'rebate', 'notice', 'alert', 'checkpoint', 'reverify',
];

const URL_FEATURE_NAMES = [
  'url_length',
  'is_http_only',
  'has_ip_host',
  'subdomain_depth',
  'has_at_symbol',
  'hyphen_count',
  'digit_count',
  'suspicious_tld',
  'punycode_homoglyph',
  'suspicious_keyword_count',
  'brand_impersonation_pattern',
  'lexical_entropy',
  'is_url_shortener',
  'non_standard_port',
];

function shannonEntropy(input: string): number {
  const counts = new Map<string, number>();
  for (const ch of input) counts.set(ch, (counts.get(ch) || 0) + 1);
  let entropy = 0;
  for (const c of counts.values()) {
    const p = c / input.length;
    entropy -= p * Math.log2(p);
  }
  return Number(entropy.toFixed(2));
}

function levenshteinDistance(a: string, b: string): number {
  if (a === b) return 0;
  if (a.length === 0) return b.length;
  if (b.length === 0) return a.length;
  const dp: number[] = Array.from({ length: b.length + 1 }, (_, j) => j);
  for (let i = 1; i <= a.length; i++) {
    let prev = dp[0];
    dp[0] = i;
    for (let j = 1; j <= b.length; j++) {
      const temp = dp[j];
      const cost = a[i - 1] === b[j - 1] ? 0 : 1;
      dp[j] = Math.min(dp[j] + 1, dp[j - 1] + 1, prev + cost);
      prev = temp;
    }
  }
  return dp[b.length];
}

function isOfficialDomainForBrand(domain: string, brand: string): boolean {
  const officialList = OFFICIAL_BRAND_DOMAINS[brand] || [`${brand}.com`];
  if (officialList.some((allowed) => domain === allowed || domain.endsWith(`.${allowed}`))) {
    return true;
  }
  return (
    domain === `${brand}.org` ||
    domain === `${brand}.gov` ||
    domain === `${brand}.edu`
  );
}

function isAnyOfficialDomain(domain: string): boolean {
  return KNOWN_BRANDS.some((brand) => isOfficialDomainForBrand(domain, brand));
}

export function extractUrlFeatureVector(rawUrl: string): {
  vector: number[];
  parsedMeta: {
    protocol: string;
    domain: string;
    subdomain: string;
    path: string;
    hasIpAddress: boolean;
    urlLength: number;
    subdomainCount: number;
    suspiciousCharsCount: number;
    entropy: number;
    keywordsDetected: string[];
    suspiciousTld: boolean;
    hasPunycode: boolean;
    brandImpersonation: string | null;
    isShortener: boolean;
    nonStandardPort: boolean;
    isOfficialDomain: boolean;
    hyphenCount: number;
  };
} {
  const safe = parseAndValidateUrl(rawUrl);
  const urlStr = safe.valid ? safe.normalizedUrl : rawUrl.trim();
  const hostname = safe.valid ? safe.hostname : '';
  const protocol = safe.valid ? safe.protocol : 'http';
  const pathname = safe.valid ? `${safe.pathname}${safe.search}` : '/';

  const parts = hostname.split('.').filter(Boolean);
  const isIp = /^\d{1,3}(\.\d{1,3}){3}$/.test(hostname);
  const domain = isIp ? hostname : parts.length >= 2 ? parts.slice(-2).join('.') : hostname;
  const subdomain = isIp ? '' : parts.length > 2 ? parts.slice(0, -2).join('.') : '';
  const subdomainCount = isIp ? 0 : Math.max(0, parts.length - 2);

  const isHttpOnly = safe.hasExplicitScheme && protocol === 'http' ? 1 : 0;
  const hasAt = urlStr.includes('@') ? 1 : 0;
  const hyphenCount = (hostname.match(/-/g) || []).length;
  const digitCount = (hostname.match(/\d/g) || []).length;
  const suspiciousTld = SUSPICIOUS_TLDS.some((tld) => hostname.endsWith(tld));
  const hasPunycode = hostname.includes('xn--');
  const isShortener = URL_SHORTENERS.has(domain);
  const nonStandardPort = Boolean(safe.valid && safe.port && safe.port !== '80' && safe.port !== '443');
  const isOfficialDomain = !isIp && !hasAt && isAnyOfficialDomain(domain);

  const lowerFull = urlStr.toLowerCase();
  const keywordsDetected = URL_SUSPICIOUS_KEYWORDS.filter((kw) => lowerFull.includes(kw));

  let brandImpersonation: string | null = null;
  const hostNoTld = isIp ? hostname : parts.length > 1 ? parts.slice(0, -1).join('.') : hostname;
  const normalizedHostA = hostNoTld
    .replace(/0/g, 'o')
    .replace(/1/g, 'l')
    .replace(/3/g, 'e')
    .replace(/5/g, 's')
    .replace(/4/g, 'a')
    .replace(/rn/g, 'm')
    .replace(/vv/g, 'w');
  const normalizedHostB = normalizedHostA.replace(/1/g, 'i').replace(/l/g, 'i');
  const hostTokens = normalizedHostA
    .split(/[^a-z0-9]+/)
    .filter((tok) => tok.length >= 3 && !SAFE_COMMON_TOKENS.has(tok));

  for (const brand of KNOWN_BRANDS) {
    if (isOfficialDomainForBrand(domain, brand)) continue;

    const aliases = TYPOSQUAT_EXACT_ALIASES[brand] || [];
    const aliasHit = aliases.some((alias) => hostNoTld.includes(alias));
    if (aliasHit) {
      brandImpersonation = brand;
      break;
    }

    if (brand === 'irs') {
      if (hostTokens.includes('irs')) {
        brandImpersonation = brand;
        break;
      }
      continue;
    }

    if (normalizedHostA.includes(brand) || normalizedHostB.includes(brand.replace(/l/g, 'i'))) {
      brandImpersonation = brand;
      break;
    }

    if (brand.length >= 6) {
      const fuzzyHit = hostTokens.some(
        (tok) => tok.length >= 5 && levenshteinDistance(tok, brand) <= 1
      );
      if (fuzzyHit) {
        brandImpersonation = brand;
        break;
      }
    }
  }

  // Detect brand lures embedded in path/query on unrelated domains alongside auth keywords
  if (!brandImpersonation && !isOfficialDomain && keywordsDetected.length > 0) {
    const lowerPath = pathname.toLowerCase();
    for (const brand of KNOWN_BRANDS) {
      if (brand.length >= 5 && lowerPath.includes(brand)) {
        brandImpersonation = `${brand} (path lure)`;
        break;
      }
    }
  }

  const suspiciousCharsCount =
    hyphenCount +
    (urlStr.match(/[@%$!*]/g) || []).length +
    (urlStr.match(/\?/g) || []).length;

  const entropy = shannonEntropy(hostname || urlStr);

  const vector = [
    urlStr.length,
    isHttpOnly,
    isIp ? 1 : 0,
    subdomainCount,
    hasAt,
    hyphenCount,
    digitCount,
    suspiciousTld ? 1 : 0,
    hasPunycode ? 1 : 0,
    keywordsDetected.length,
    brandImpersonation ? 1 : 0,
    entropy,
    isShortener ? 1 : 0,
    nonStandardPort ? 1 : 0,
  ];

  return {
    vector,
    parsedMeta: {
      protocol,
      domain,
      subdomain,
      path: pathname,
      hasIpAddress: isIp,
      urlLength: urlStr.length,
      subdomainCount,
      suspiciousCharsCount,
      entropy,
      keywordsDetected,
      suspiciousTld,
      hasPunycode,
      brandImpersonation,
      isShortener,
      nonStandardPort,
      isOfficialDomain,
      hyphenCount,
    },
  };
}

const EMAIL_STRUCT_FEATURE_NAMES = [
  'urgency_cue_count',
  'credential_cue_count',
  'payment_cue_count',
  'suspicious_link_count',
  'ip_or_http_link',
  'impersonation_cue_count',
];

function extractEmailStructuralFeatures(text: string): {
  vector: number[];
  urgencySignals: string[];
  impersonationSignals: string[];
  extractedLinks: string[];
} {
  const lower = text.toLowerCase();
  const urgencyList = ['urgent', 'immediately', 'within 24 hours', 'within 12 hours', 'final notice', 'final warning', 'expires today', 'suspended', 'locked', 'action required', 'asap', 'right now'];
  const credList = ['verify your identity', 'confirm your credentials', 'password', 'pin', 'ssn', 'one-time passcode', '2fa', 'seed phrase', 'recovery phrase', 'sign in', 're-authenticate', 'login'];
  const payList = ['wire transfer', 'gift card', 'debit card', 'credit card', 'routing number', 'customs fee', 'crypto', 'bitcoin', 'settlement', 'invoice overdue'];

  const urgencySignals = urgencyList.filter((p) => lower.includes(p));
  const credHits = credList.filter((p) => lower.includes(p));
  const payHits = payList.filter((p) => lower.includes(p));

  const links = text.match(/https?:\/\/[^\s<>")]+/gi) || [];
  let suspiciousLinks = 0;
  let ipOrHttp = 0;
  const impersonationSignals: string[] = [];

  for (const link of links) {
    const { parsedMeta } = extractUrlFeatureVector(link);
    if (parsedMeta.protocol === 'http' || parsedMeta.hasIpAddress) ipOrHttp++;
    if (parsedMeta.suspiciousTld || parsedMeta.brandImpersonation || parsedMeta.hasIpAddress || parsedMeta.hasPunycode) {
      suspiciousLinks++;
    }
    if (parsedMeta.brandImpersonation) {
      impersonationSignals.push(`Link domain mimics "${parsedMeta.brandImpersonation}" (${parsedMeta.domain})`);
    }
  }

  for (const brand of KNOWN_BRANDS) {
    if (lower.includes(brand) && (lower.includes('0') || lower.includes('1') || suspiciousLinks > 0 || credHits.length > 0)) {
      if (!impersonationSignals.some((s) => s.includes(brand))) {
        impersonationSignals.push(`References "${brand}" alongside verification or lookalike cues`);
      }
    }
  }

  if (lower.includes('ceo') || lower.includes('director') || lower.includes('hr ') || lower.includes('helpdesk')) {
    if (urgencySignals.length > 0 || payHits.length > 0) {
      impersonationSignals.push('Executive or IT helpdesk authority framing');
    }
  }

  return {
    vector: [
      urgencySignals.length,
      credHits.length,
      payHits.length,
      suspiciousLinks,
      ipOrHttp,
      impersonationSignals.length,
    ],
    urgencySignals,
    impersonationSignals,
    extractedLinks: links,
  };
}

export class PhishNetMLEngine {
  public emailVectorizer = new TfidfVectorizer();
  public emailLR = new LogisticRegressionClassifier();
  public emailRF = new RandomForestClassifier();

  public urlRF = new RandomForestClassifier();
  public urlLR = new LogisticRegressionClassifier();
  public urlVectorizer = new TfidfVectorizer();

  public msgVectorizer = new TfidfVectorizer();
  public msgLR = new LogisticRegressionClassifier();

  public evaluationMetrics: ModelEvaluationMetrics[] = [];
  private tlsInspector: TlsInspectorFn = defaultPassiveTlsInspector;

  constructor(tlsInspector?: TlsInspectorFn) {
    if (tlsInspector) {
      this.tlsInspector = tlsInspector;
    }
    this.trainAllModels();
  }

  public setTlsInspector(inspector: TlsInspectorFn): void {
    this.tlsInspector = inspector;
  }

  private trainAllModels(): void {
    // 1. EMAIL PIPELINE (TF-IDF + Logistic Regression + Structural Random Forest)
    const emailSplit = stratifiedSplit<LabeledTextSample>(EMAIL_DATASET, 0.2, 42);
    this.emailVectorizer.fit(emailSplit.train.map((s) => s.text), 200);
    const XEmailTrain = this.emailVectorizer.transform(emailSplit.train.map((s) => s.text));
    const yEmailTrain = emailSplit.train.map((s) => s.label);
    this.emailLR.fit(XEmailTrain, yEmailTrain, 280, 0.85, 0.006);

    const XEmailStructTrain = emailSplit.train.map((s) => extractEmailStructuralFeatures(s.text).vector);
    this.emailRF.fit(XEmailStructTrain, yEmailTrain, 17, 101);

    const XEmailTest = this.emailVectorizer.transform(emailSplit.test.map((s) => s.text));
    const XEmailStructTest = emailSplit.test.map((s) => extractEmailStructuralFeatures(s.text).vector);
    const yEmailTest = emailSplit.test.map((s) => s.label);

    const emailLRProbs = XEmailTest.map((x) => this.emailLR.predictProba(x));
    const emailRFProbs = XEmailStructTest.map((x) => this.emailRF.predictProba(x));
    const emailLREval = computeEvaluation(yEmailTest, emailLRProbs);
    const emailRFEval = computeEvaluation(yEmailTest, emailRFProbs);

    // 2. URL PIPELINE (Structural Random Forest + Lexical TF-IDF Logistic Regression)
    const urlSplit = stratifiedSplit<LabeledUrlSample>(URL_DATASET, 0.2, 77);
    const XUrlTrain = urlSplit.train.map((s) => extractUrlFeatureVector(s.url).vector);
    const yUrlTrain = urlSplit.train.map((s) => s.label);
    this.urlRF.fit(XUrlTrain, yUrlTrain, 19, 202);

    this.urlVectorizer.fit(urlSplit.train.map((s) => s.url.replace(/[/:.?=&_-]+/g, ' ')), 160);
    const XUrlTextTrain = this.urlVectorizer.transform(urlSplit.train.map((s) => s.url.replace(/[/:.?=&_-]+/g, ' ')));
    this.urlLR.fit(XUrlTextTrain, yUrlTrain, 260, 0.8, 0.008);

    const XUrlTest = urlSplit.test.map((s) => extractUrlFeatureVector(s.url).vector);
    const yUrlTest = urlSplit.test.map((s) => s.label);
    const urlRFProbs = XUrlTest.map((x) => this.urlRF.predictProba(x));
    const urlRFEval = computeEvaluation(yUrlTest, urlRFProbs);

    // 3. MESSAGE PIPELINE (TF-IDF + Logistic Regression)
    const msgSplit = stratifiedSplit<LabeledTextSample>(MESSAGE_DATASET, 0.2, 99);
    this.msgVectorizer.fit(msgSplit.train.map((s) => s.text), 180);
    const XMsgTrain = this.msgVectorizer.transform(msgSplit.train.map((s) => s.text));
    const yMsgTrain = msgSplit.train.map((s) => s.label);
    this.msgLR.fit(XMsgTrain, yMsgTrain, 280, 0.85, 0.006);

    const XMsgTest = this.msgVectorizer.transform(msgSplit.test.map((s) => s.text));
    const yMsgTest = msgSplit.test.map((s) => s.label);
    const msgLRProbs = XMsgTest.map((x) => this.msgLR.predictProba(x));
    const msgLREval = computeEvaluation(yMsgTest, msgLRProbs);

    this.evaluationMetrics = [
      {
        id: 'email-lr',
        name: 'Email NLP Classifier',
        module: 'Email Scanner',
        algorithm: 'TF-IDF + Logistic Regression',
        datasetSource: DATASET_METADATA.email.name,
        trainSamples: emailSplit.train.length,
        testSamples: emailSplit.test.length,
        ...emailLREval,
        topGlobalFeatures: this.emailVectorizer.featureNames
          .map((feature, idx) => ({ feature, weight: Number(this.emailLR.weights[idx].toFixed(3)) }))
          .sort((a, b) => Math.abs(b.weight) - Math.abs(a.weight))
          .slice(0, 8),
      },
      {
        id: 'email-rf',
        name: 'Email Behavioral Ensemble',
        module: 'Email Scanner',
        algorithm: 'Random Forest (17 Trees)',
        datasetSource: DATASET_METADATA.email.name,
        trainSamples: emailSplit.train.length,
        testSamples: emailSplit.test.length,
        ...emailRFEval,
        topGlobalFeatures: EMAIL_STRUCT_FEATURE_NAMES.map((feature, idx) => ({
          feature,
          weight: Number((this.emailRF.importances[idx] || 0).toFixed(3)),
        })).sort((a, b) => b.weight - a.weight),
      },
      {
        id: 'url-rf',
        name: 'URL Structural Classifier',
        module: 'URL & Website Analyzer',
        algorithm: 'Random Forest (19 Trees)',
        datasetSource: DATASET_METADATA.url.name,
        trainSamples: urlSplit.train.length,
        testSamples: urlSplit.test.length,
        ...urlRFEval,
        topGlobalFeatures: URL_FEATURE_NAMES.map((feature, idx) => ({
          feature,
          weight: Number((this.urlRF.importances[idx] || 0).toFixed(3)),
        }))
          .sort((a, b) => b.weight - a.weight)
          .slice(0, 8),
      },
      {
        id: 'msg-lr',
        name: 'Smishing & Fraud Classifier',
        module: 'Message Scanner',
        algorithm: 'TF-IDF + Logistic Regression',
        datasetSource: DATASET_METADATA.message.name,
        trainSamples: msgSplit.train.length,
        testSamples: msgSplit.test.length,
        ...msgLREval,
        topGlobalFeatures: this.msgVectorizer.featureNames
          .map((feature, idx) => ({ feature, weight: Number(this.msgLR.weights[idx].toFixed(3)) }))
          .sort((a, b) => Math.abs(b.weight) - Math.abs(a.weight))
          .slice(0, 8),
      },
    ];
  }

  private classifyScore(riskScore: number): ThreatClassification {
    if (riskScore >= 65) return 'Likely Phishing';
    if (riskScore >= 35) return 'Suspicious';
    return 'Likely Safe';
  }

  private computeConfidence(prob: number): number {
    // Confidence rises when probability moves away from the 0.50 decision boundary
    const distance = Math.abs(prob - 0.5) * 2;
    return Number((55 + distance * 43).toFixed(1));
  }

  public analyzeEmail(subject: string, sender: string, body: string, replyTo = ''): {
    extractedLinks: string[];
    extractedLinkRisks: Array<{
      url: string;
      domain: string;
      riskScore: number;
      classification: ThreatClassification;
    }>;
    urgencySignals: string[];
    impersonationSignals: string[];
    tfidfTokens: Array<{
      token: string;
      tf: number;
      idf: number;
      tfidfScore: number;
      lrWeight: number;
      contribution: number;
      direction: 'phishing' | 'safe' | 'neutral';
    }>;
    headerChecks: {
      replyToMismatch: boolean;
      suspiciousSenderDomain: boolean;
      displayNameSpoof: boolean;
      notes: string[];
    };
    emailStats: {
      wordCount: number;
      charCount: number;
      uppercaseRatio: number;
      linkCount: number;
    };
    explanation: ExplainableReport;
  } {
    const combined = `Subject: ${subject} From: ${sender} ${body}`;
    const tfidfVec = this.emailVectorizer.transformSingle(combined);
    const lrProb = this.emailLR.predictProba(tfidfVec);
    const tfidfTokens = this.emailVectorizer.inspectDocument(combined, this.emailLR.weights);

    const struct = extractEmailStructuralFeatures(combined);
    const rfProb = this.emailRF.predictProba(struct.vector);

    // Inspect each extracted link individually via the URL Random Forest pipeline
    const extractedLinkRisks = struct.extractedLinks.slice(0, 8).map((link) => {
      const linkAnalysis = this.analyzeUrl(link);
      return {
        url: link,
        domain: linkAnalysis.meta.domain,
        riskScore: linkAnalysis.explanation.riskScore,
        classification: linkAnalysis.explanation.classification,
      };
    });

    // Header integrity & sender spoofing checks
    const senderEmailMatch = sender.match(/[a-z0-9._%+-]+@([a-z0-9.-]+)/i);
    const senderDomain = senderEmailMatch ? senderEmailMatch[1].toLowerCase() : '';
    const replyToMatch = replyTo.match(/[a-z0-9._%+-]+@([a-z0-9.-]+)/i);
    const replyToDomain = replyToMatch ? replyToMatch[1].toLowerCase() : '';

    const replyToMismatch = Boolean(senderDomain && replyToDomain && senderDomain !== replyToDomain);
    const suspiciousSenderDomain = Boolean(
      senderDomain &&
        (SUSPICIOUS_TLDS.some((t) => senderDomain.endsWith(t)) ||
          KNOWN_BRANDS.some(
            (b) =>
              senderDomain.replace(/0/g, 'o').replace(/1/g, 'l').includes(b) &&
              !senderDomain.endsWith(`${b}.com`) &&
              !senderDomain.endsWith(`${b}.org`) &&
              !senderDomain.endsWith(`${b}.edu`)
          ))
    );
    const displayNameSpoof =
      sender.includes('<') &&
      KNOWN_BRANDS.some((b) => sender.split('<')[0].toLowerCase().includes(b)) &&
      suspiciousSenderDomain;

    const headerNotes: string[] = [];
    if (replyToMismatch) {
      headerNotes.push(`Reply-To domain (${replyToDomain}) differs from From domain (${senderDomain}).`);
    }
    if (suspiciousSenderDomain) {
      headerNotes.push(`Sender domain "${senderDomain}" matches lookalike or elevated-risk TLD heuristics.`);
    }
    if (displayNameSpoof) {
      headerNotes.push('Display name references a known brand while sending from an unrelated domain.');
    }
    if (headerNotes.length === 0) {
      headerNotes.push(senderDomain ? `Sender domain "${senderDomain}" passed basic structural header checks.` : 'No explicit sender domain header supplied.');
    }

    // Weighted ensemble + calibrated signal adjustment
    let combinedProb = 0.55 * lrProb + 0.45 * rfProb;
    if (struct.urgencySignals.length > 0 && struct.extractedLinks.length > 0) {
      combinedProb = Math.min(0.98, combinedProb + 0.08);
    }
    if (struct.impersonationSignals.length > 0 || suspiciousSenderDomain) {
      combinedProb = Math.min(0.99, combinedProb + 0.1);
    }
    if (replyToMismatch) {
      combinedProb = Math.min(0.99, combinedProb + 0.08);
    }

    const riskScore = Number((combinedProb * 100).toFixed(1));
    const classification = this.classifyScore(riskScore);
    const confidence = this.computeConfidence(combinedProb);

    const lrTop = this.emailLR.explain(tfidfVec, this.emailVectorizer.featureNames, 5);
    const topFeatures: FeatureAttribution[] = [
      ...lrTop.map((item) => ({
        feature: item.feature,
        label: `Token "${item.feature.replace(/_/g, ' ')}"`,
        contribution: Number((item.contribution * 10).toFixed(2)),
        value: item.contribution > 0 ? 'Phishing cue' : 'Benign cue',
        category: 'semantic' as const,
      })),
    ];

    if (struct.urgencySignals.length > 0) {
      topFeatures.unshift({
        feature: 'urgency_language',
        label: 'Urgency & Time Pressure',
        contribution: Number((struct.urgencySignals.length * 1.4).toFixed(2)),
        value: `${struct.urgencySignals.length} trigger(s)`,
        category: 'behavioral',
      });
    }
    if (struct.impersonationSignals.length > 0 || suspiciousSenderDomain) {
      topFeatures.unshift({
        feature: 'brand_or_role_impersonation',
        label: 'Impersonation / Sender Pattern',
        contribution: Number(((struct.impersonationSignals.length + (suspiciousSenderDomain ? 1 : 0)) * 1.6).toFixed(2)),
        value: struct.impersonationSignals[0] || `Suspicious domain (${senderDomain})`,
        category: 'structural',
      });
    }

    const indicatorsTriggered: string[] = [];
    if (struct.urgencySignals.length > 0) indicatorsTriggered.push('urgent_account_suspension');
    if (struct.impersonationSignals.length > 0 || suspiciousSenderDomain) indicatorsTriggered.push('lookalike_sender_mismatch');
    if (struct.vector[1] > 0) indicatorsTriggered.push('verify_credentials_now');
    if (struct.vector[2] > 0) indicatorsTriggered.push('gift_card_wire_request');
    if (struct.vector[4] > 0) indicatorsTriggered.push('unencrypted_http_login');

    const words = body.trim().split(/\s+/).filter(Boolean);
    const alphaChars = body.replace(/[^a-zA-Z]/g, '');
    const upperChars = body.replace(/[^A-Z]/g, '');
    const uppercaseRatio = alphaChars.length > 0 ? Number(((upperChars.length / alphaChars.length) * 100).toFixed(1)) : 0;

    const recommendations =
      classification === 'Likely Phishing'
        ? [
            'Do not click any embedded links or download attachments from this email.',
            'Verify the sender independently via an official website or known internal directory.',
            'Report this message to your IT security or institutional phishing response team.',
            'If credentials were entered, immediately rotate your password and revoke active MFA sessions.',
          ]
        : classification === 'Suspicious'
          ? [
              'Inspect the sender full email domain carefully for subtle character substitutions.',
              'Hover over links without clicking to verify the destination domain matches the organization.',
              'Confirm any urgent financial or account requests over a secondary verified channel.',
            ]
          : [
              'No high-risk phishing indicators were identified by the NLP and behavioral ensemble.',
              'Continue standard email hygiene: confirm unexpected attachments before opening.',
            ];

    return {
      extractedLinks: struct.extractedLinks,
      extractedLinkRisks,
      urgencySignals: struct.urgencySignals,
      impersonationSignals: struct.impersonationSignals,
      tfidfTokens,
      headerChecks: {
        replyToMismatch,
        suspiciousSenderDomain,
        displayNameSpoof,
        notes: headerNotes,
      },
      emailStats: {
        wordCount: words.length,
        charCount: body.length,
        uppercaseRatio,
        linkCount: struct.extractedLinks.length,
      },
      explanation: {
        riskScore,
        confidence,
        classification,
        modelEnsemble: 'TF-IDF + Logistic Regression (55%) & Structural Random Forest (45%)',
        summary:
          classification === 'Likely Phishing'
            ? `Model analysis assigned a high risk score (${riskScore}/100) driven by ${struct.urgencySignals.length > 0 ? 'urgency framing, ' : ''}${struct.impersonationSignals.length > 0 || suspiciousSenderDomain ? 'impersonation cues, ' : ''}and high-weight phishing vocabulary.`
            : classification === 'Suspicious'
              ? `Moderate phishing indicators detected (${riskScore}/100). Manual verification of sender authenticity and destination links is advised.`
              : `Linguistic and structural patterns align closely with legitimate correspondence (${riskScore}/100).`,
        disclaimer:
          'Probabilistic AI assessment based on linguistic and structural patterns; treat predictions as decision support rather than definitive proof.',
        topFeatures: topFeatures.slice(0, 6),
        indicatorsTriggered,
        recommendations,
      },
    };
  }

  public analyzeUrl(rawUrl: string): {
    meta: ReturnType<typeof extractUrlFeatureVector>['parsedMeta'] & { signaturesMatched: string[] };
    explanation: ExplainableReport;
  } {
    const safe = parseAndValidateUrl(rawUrl);
    const targetUrl = safe.valid ? safe.normalizedUrl : rawUrl.trim();
    const { vector, parsedMeta } = extractUrlFeatureVector(rawUrl);
    const rfProb = this.urlRF.predictProba(vector);
    const tokenizedUrl = targetUrl.replace(/[/:.?=&_-]+/g, ' ');
    const lrProb = this.urlLR.predictProba(this.urlVectorizer.transformSingle(tokenizedUrl));

    let combinedProb = 0.65 * rfProb + 0.35 * lrProb;
    const explicitHttp = vector[1] === 1;
    const hasAtSymbol = vector[4] === 1;

    if (parsedMeta.brandImpersonation) combinedProb = Math.max(combinedProb, 0.87);
    if (parsedMeta.hasIpAddress) combinedProb = Math.max(combinedProb, 0.85);
    if (parsedMeta.hasPunycode) combinedProb = Math.max(combinedProb, 0.86);
    if (hasAtSymbol) combinedProb = Math.max(combinedProb, 0.88);
    if (parsedMeta.nonStandardPort) combinedProb = Math.max(combinedProb, 0.72);
    if (parsedMeta.isShortener) {
      combinedProb = Math.max(combinedProb, parsedMeta.keywordsDetected.length > 0 ? 0.68 : 0.48);
    }
    if (parsedMeta.suspiciousTld && parsedMeta.keywordsDetected.length > 0) {
      combinedProb = Math.max(combinedProb, 0.78);
    } else if (parsedMeta.suspiciousTld) {
      combinedProb = Math.max(combinedProb, 0.46);
    }
    if (parsedMeta.subdomainCount >= 3 && parsedMeta.keywordsDetected.length > 0) {
      combinedProb = Math.max(combinedProb, 0.76);
    }
    if (parsedMeta.hyphenCount >= 3 && parsedMeta.keywordsDetected.length > 0) {
      combinedProb = Math.max(combinedProb, 0.74);
    }
    if (parsedMeta.keywordsDetected.length >= 3 && !parsedMeta.isOfficialDomain) {
      combinedProb = Math.max(combinedProb, 0.72);
    }
    if (explicitHttp && parsedMeta.keywordsDetected.length > 0) {
      combinedProb = Math.min(0.98, Math.max(combinedProb + 0.14, 0.66));
    } else if (explicitHttp) {
      combinedProb = Math.min(0.97, combinedProb + 0.08);
    }

    // Reduce false positives on verified official domains (when no IP, @ redirect, or punycode)
    if (
      parsedMeta.isOfficialDomain &&
      !parsedMeta.brandImpersonation &&
      !parsedMeta.hasIpAddress &&
      !parsedMeta.hasPunycode &&
      !hasAtSymbol &&
      !explicitHttp
    ) {
      combinedProb = Math.min(combinedProb, 0.22);
    }

    const signaturesMatched: string[] = [];
    if (parsedMeta.brandImpersonation) {
      signaturesMatched.push(
        parsedMeta.brandImpersonation.includes('(path lure)') ? 'Path Brand Lure' : 'Typosquatted Brand'
      );
    }
    if (parsedMeta.hasIpAddress) signaturesMatched.push('Raw IPv4 Host');
    if (parsedMeta.hasPunycode) signaturesMatched.push('Punycode IDN');
    if (hasAtSymbol) signaturesMatched.push('At-Symbol Redirect');
    if (parsedMeta.suspiciousTld) signaturesMatched.push('High-Risk TLD');
    if (parsedMeta.isShortener) signaturesMatched.push('URL Shortener');
    if (explicitHttp) signaturesMatched.push('Plaintext HTTP');
    if (parsedMeta.nonStandardPort) signaturesMatched.push('Non-Standard Port');
    if (parsedMeta.subdomainCount >= 3) signaturesMatched.push('Deep Subdomains');
    if (parsedMeta.hyphenCount >= 3) signaturesMatched.push('Hyphen Obfuscation');
    if (parsedMeta.keywordsDetected.length > 0) signaturesMatched.push('Auth/Action Keywords');
    if (parsedMeta.entropy >= 3.9 && !parsedMeta.isOfficialDomain) signaturesMatched.push('High Entropy Host');

    const riskScore = Number((combinedProb * 100).toFixed(1));
    const classification = this.classifyScore(riskScore);
    const confidence = this.computeConfidence(combinedProb);

    const topFeatures: FeatureAttribution[] = [
      {
        feature: 'brand_impersonation_pattern',
        label: 'Brand / Lookalike Domain Check',
        contribution: parsedMeta.brandImpersonation ? 3.8 : -0.9,
        value: parsedMeta.brandImpersonation ? `Mimics ${parsedMeta.brandImpersonation}` : 'No impersonation detected',
        category: 'structural',
      },
      {
        feature: 'protocol_security',
        label: 'Transport Protocol (HTTPS)',
        contribution: explicitHttp ? 2.1 : -1.1,
        value: explicitHttp ? 'HTTP (Unencrypted)' : 'HTTPS',
        category: 'security',
      },
      {
        feature: 'suspicious_keywords',
        label: 'Sensitive Action Keywords',
        contribution: parsedMeta.keywordsDetected.length > 0 ? Number((parsedMeta.keywordsDetected.length * 0.95).toFixed(2)) : -0.4,
        value: parsedMeta.keywordsDetected.length > 0 ? parsedMeta.keywordsDetected.slice(0, 5).join(', ') : 'None',
        category: 'lexical',
      },
      {
        feature: 'suspicious_tld',
        label: 'Top-Level Domain & Shortener Risk',
        contribution: parsedMeta.suspiciousTld || parsedMeta.isShortener ? 2.1 : -0.6,
        value: parsedMeta.isShortener
          ? 'URL Shortener Redirect'
          : parsedMeta.suspiciousTld
            ? 'High-abuse TLD'
            : 'Standard TLD',
        category: 'structural',
      },
      {
        feature: 'ip_literal_check',
        label: 'IP-Literal / Redirect Check',
        contribution: parsedMeta.hasIpAddress || hasAtSymbol ? 3.2 : -0.4,
        value: parsedMeta.hasIpAddress ? 'Raw IP host' : hasAtSymbol ? '@ Credential Redirect' : 'Named DNS host',
        category: 'security',
      },
      {
        feature: 'url_length',
        label: 'URL String Length & Obfuscation',
        contribution: parsedMeta.urlLength > 60 || parsedMeta.hyphenCount >= 3 ? 1.4 : -0.5,
        value: `${parsedMeta.urlLength} chars (${parsedMeta.hyphenCount} hyphens)`,
        category: 'structural',
      },
    ];

    const indicatorsTriggered: string[] = [];
    if (parsedMeta.hasIpAddress) indicatorsTriggered.push('ip_literal_hostname');
    if (parsedMeta.brandImpersonation) indicatorsTriggered.push('typosquatted_brand_domain');
    if (parsedMeta.hasPunycode) indicatorsTriggered.push('punycode_homoglyph');
    if (parsedMeta.suspiciousTld) indicatorsTriggered.push('suspicious_tld_cluster');
    if (explicitHttp) indicatorsTriggered.push('unencrypted_http_login');
    if (parsedMeta.subdomainCount >= 3) indicatorsTriggered.push('excessive_subdomain_depth');
    if (hasAtSymbol) indicatorsTriggered.push('at_symbol_url_redirect');

    const recommendations =
      classification === 'Likely Phishing'
        ? [
            'Avoid visiting this URL or entering any login, payment, or personal information.',
            'Navigate directly to the service by typing its official domain manually in a fresh tab.',
            'Add the domain to your institutional or browser blocklist.',
          ]
        : classification === 'Suspicious'
          ? [
              'Proceed cautiously: verify the root domain and confirm HTTPS certificate ownership before submitting data.',
              'Check whether this link arrived via an unsolicited message or masked redirect.',
            ]
          : [
              'URL structure and domain patterns appear consistent with benign web addresses.',
              'Always confirm the browser padlock and domain spelling before entering credentials.',
            ];

    return {
      meta: {
        ...parsedMeta,
        signaturesMatched,
      },
      explanation: {
        riskScore,
        confidence,
        classification,
        modelEnsemble: 'URL Structural Random Forest (65%) & Lexical TF-IDF Logistic Regression (35%)',
        summary:
          classification === 'Likely Phishing'
            ? `URL scored ${riskScore}/100 due to ${Math.max(1, signaturesMatched.length)} phishing signature(s): ${signaturesMatched.slice(0, 3).join(', ')}.`
            : classification === 'Suspicious'
              ? `URL exhibits moderate structural anomalies (${riskScore}/100): ${signaturesMatched.join(', ') || 'elevated lexical profile'}. Verify destination before interacting.`
              : `URL structure, TLD, and lexical profile appear consistent with standard legitimate URLs (${riskScore}/100).`,
        disclaimer:
          'URLs are analyzed statically as structured data without opening pages or executing scripts. Risk scores are probabilistic indicators.',
        topFeatures,
        indicatorsTriggered,
        recommendations,
      },
    };
  }

  public async assessWebsite(rawUrl: string): Promise<{
    url: string;
    domain: string;
    httpsEnabled: boolean;
    tlsSummary: TlsCertificateSummary;
    domainPatterns: string[];
    riskIndicators: Array<{ indicator: string; severity: 'low' | 'medium' | 'high'; detail: string }>;
    explanation: ExplainableReport;
  }> {
    const safe = parseAndValidateUrl(rawUrl);
    const urlResult = this.analyzeUrl(rawUrl);
    const httpsEnabled = urlResult.meta.protocol === 'https';

    const tlsSummary = await this.tlsInspector(
      safe.valid ? safe.hostname : urlResult.meta.domain,
      httpsEnabled
    );

    const domainPatterns: string[] = [];
    const riskIndicators: Array<{ indicator: string; severity: 'low' | 'medium' | 'high'; detail: string }> = [];

    if (!httpsEnabled) {
      domainPatterns.push('Unencrypted HTTP transport');
      riskIndicators.push({
        indicator: 'Missing HTTPS Encryption',
        severity: 'high',
        detail: 'Site operates over plaintext HTTP, exposing submitted forms and credentials in transit.',
      });
    } else if (tlsSummary.valid === false) {
      domainPatterns.push('Untrusted or expired TLS certificate');
      riskIndicators.push({
        indicator: 'Invalid TLS Chain',
        severity: 'high',
        detail: tlsSummary.note,
      });
    } else if (tlsSummary.valid === true) {
      domainPatterns.push(`TLS issued by ${tlsSummary.issuer || 'Trusted CA'}`);
      riskIndicators.push({
        indicator: 'Valid TLS Certificate',
        severity: 'low',
        detail: `Certificate subject "${tlsSummary.subject}" verified (${tlsSummary.daysRemaining ?? 'N/A'} days remaining).`,
      });
    }

    if (urlResult.meta.brandImpersonation) {
      domainPatterns.push(`Lookalike brand pattern: ${urlResult.meta.brandImpersonation}`);
      riskIndicators.push({
        indicator: 'Potential Brand Impersonation',
        severity: 'high',
        detail: `Domain "${urlResult.meta.domain}" closely resembles "${urlResult.meta.brandImpersonation}" while hosted on a non-official domain.`,
      });
    }

    if (urlResult.meta.hasPunycode) {
      domainPatterns.push('Internationalized Punycode (IDN) Homoglyph');
      riskIndicators.push({
        indicator: 'Punycode Homoglyph Encoding',
        severity: 'high',
        detail: 'Hostname contains "xn--" Punycode encoding often abused in lookalike domain attacks.',
      });
    }

    if (urlResult.meta.suspiciousTld) {
      domainPatterns.push('High-abuse generic/free TLD');
      riskIndicators.push({
        indicator: 'Elevated-Risk Top-Level Domain',
        severity: 'medium',
        detail: `Domain "${urlResult.meta.domain}" uses a TLD frequently observed in short-lived phishing campaigns.`,
      });
    }

    if (urlResult.meta.subdomainCount >= 3) {
      domainPatterns.push(`Deep subdomain nesting (${urlResult.meta.subdomainCount} levels)`);
      riskIndicators.push({
        indicator: 'Subdomain Nesting Anomaly',
        severity: 'medium',
        detail: 'Multiple subdomains can disguise the actual registered root domain to users on mobile screens.',
      });
    }

    if (riskIndicators.length === 0) {
      riskIndicators.push({
        indicator: 'Nominal Domain Structure',
        severity: 'low',
        detail: 'No typosquatting, homoglyph, or suspicious TLD anomalies detected.',
      });
    }

    let adjustedScore = urlResult.explanation.riskScore;
    if (!httpsEnabled) adjustedScore = Math.min(99, adjustedScore + 12);
    if (tlsSummary.valid === false) adjustedScore = Math.min(99, adjustedScore + 14);
    if (tlsSummary.valid === true && !urlResult.meta.brandImpersonation && !urlResult.meta.suspiciousTld) {
      adjustedScore = Math.max(4, adjustedScore - 8);
    }

    adjustedScore = Number(adjustedScore.toFixed(1));
    const classification = this.classifyScore(adjustedScore);
    const confidence = this.computeConfidence(adjustedScore / 100);

    const topFeatures: FeatureAttribution[] = [
      ...urlResult.explanation.topFeatures.slice(0, 4),
      {
        feature: 'tls_certificate_status',
        label: 'TLS Certificate Verification',
        contribution: tlsSummary.valid === true ? -1.4 : tlsSummary.valid === false ? 2.6 : 0.4,
        value: tlsSummary.valid === true ? `Valid (${tlsSummary.issuer})` : tlsSummary.httpsEnabled ? 'Unverified / Timed out' : 'No HTTPS',
        category: 'security',
      },
    ];

    return {
      url: safe.valid ? safe.normalizedUrl : rawUrl,
      domain: urlResult.meta.domain,
      httpsEnabled,
      tlsSummary,
      domainPatterns,
      riskIndicators,
      explanation: {
        ...urlResult.explanation,
        riskScore: adjustedScore,
        confidence,
        classification,
        modelEnsemble: 'URL Random Forest + Passive Read-Only TLS/Domain Analyzer',
        summary: `Passive legitimacy assessment scored ${adjustedScore}/100 (${classification}). Evaluated domain pattern heuristics and read-only TLS metadata without executing website scripts.`,
        topFeatures,
      },
    };
  }

  public analyzeMessage(channel: string, message: string): {
    impersonationFlags: string[];
    paymentFlags: string[];
    urgencyFlags: string[];
    offerFlags: string[];
    explanation: ExplainableReport;
  } {
    const tfidfVec = this.msgVectorizer.transformSingle(message);
    const lrProb = this.msgLR.predictProba(tfidfVec);
    const lower = message.toLowerCase();

    const impersonationFlags = ['bank', 'irs', 'usps', 'fedex', 'dhl', 'ceo', 'manager', 'hr ', 'support', 'fraud dept', 'netflix', 'amazon', 'apple', 'whatsapp', 'paypal', 'mom']
      .filter((kw) => lower.includes(kw) && (lower.includes('verify') || lower.includes('urgent') || lower.includes('pin') || lower.includes('http') || lower.includes('gift card') || lower.includes('venmo')));

    const paymentFlags = ['gift card', 'wire', 'zelle', 'venmo', 'crypto', 'eth', 'bitcoin', 'cvv', 'pin', 'credit card', 'debit card', 'fee', 'deposit', 'ssn', 'otp', '6-digit']
      .filter((kw) => lower.includes(kw));

    const urgencyFlags = ['urgent', 'immediately', 'asap', 'right now', 'within 2 hours', 'within 4 hours', 'within 6 hours', 'final notice', 'suspended', 'frozen', 'deleted', 'shutoff']
      .filter((kw) => lower.includes(kw));

    const offerFlags = ['won ', 'winner', 'gift card', 'giveaway', 'guaranteed', 'earn $', 'bonus payout', 'loan forgiveness', 'free ']
      .filter((kw) => lower.includes(kw));

    let boostedProb = lrProb;
    if (paymentFlags.length > 0 && (urgencyFlags.length > 0 || impersonationFlags.length > 0)) {
      boostedProb = Math.min(0.98, Math.max(boostedProb, 0.78) + 0.08);
    }
    if (offerFlags.length > 0 && paymentFlags.length > 0) {
      boostedProb = Math.min(0.97, Math.max(boostedProb, 0.8));
    }

    const riskScore = Number((boostedProb * 100).toFixed(1));
    const classification = this.classifyScore(riskScore);
    const confidence = this.computeConfidence(boostedProb);

    const lrTop = this.msgLR.explain(tfidfVec, this.msgVectorizer.featureNames, 4);
    const topFeatures: FeatureAttribution[] = [
      ...lrTop.map((item) => ({
        feature: item.feature,
        label: `Token "${item.feature.replace(/_/g, ' ')}"`,
        contribution: Number((item.contribution * 10).toFixed(2)),
        value: item.contribution > 0 ? 'Fraud indicator' : 'Normal prose',
        category: 'semantic' as const,
      })),
    ];

    if (paymentFlags.length > 0) {
      topFeatures.unshift({
        feature: 'payment_or_otp_request',
        label: 'Payment / OTP Solicitation',
        contribution: Number((paymentFlags.length * 1.6).toFixed(2)),
        value: paymentFlags.join(', '),
        category: 'behavioral',
      });
    }
    if (urgencyFlags.length > 0) {
      topFeatures.unshift({
        feature: 'urgency_manipulation',
        label: 'Urgency & Pressure Framing',
        contribution: Number((urgencyFlags.length * 1.2).toFixed(2)),
        value: urgencyFlags.join(', '),
        category: 'behavioral',
      });
    }

    const indicatorsTriggered: string[] = [];
    if (paymentFlags.some((f) => f.includes('gift') || f.includes('wire') || f.includes('crypto'))) {
      indicatorsTriggered.push('gift_card_wire_request');
    }
    if (paymentFlags.some((f) => f.includes('otp') || f.includes('pin') || f.includes('6-digit'))) {
      indicatorsTriggered.push('otp_code_solicitation');
    }
    if (urgencyFlags.length > 0) indicatorsTriggered.push('urgent_account_suspension');
    if (impersonationFlags.length > 0) indicatorsTriggered.push('lookalike_sender_mismatch');

    const recommendations =
      classification === 'Likely Phishing'
        ? [
            `Do not reply, tap links, or send money/codes via this ${channel} thread.`,
            'Never share 6-digit OTP verification codes, PINs, or gift card numbers with anyone.',
            'Contact the purported sender or bank using the official number on the back of your card.',
            'Block and report the sender number/handle within your messaging app.',
          ]
        : classification === 'Suspicious'
          ? [
              'Verify the sender identity through an independent phone call or trusted contact method.',
              'Avoid acting on time-sensitive payment or link requests until confirmed.',
            ]
          : [
              'Message language aligns with typical benign communication.',
              'Stay cautious if a known contact unexpectedly asks for money or verification codes.',
            ];

    return {
      impersonationFlags,
      paymentFlags,
      urgencyFlags,
      offerFlags,
      explanation: {
        riskScore,
        confidence,
        classification,
        modelEnsemble: 'Smishing TF-IDF + Logistic Regression + Manipulation Signal Extractor',
        summary:
          classification === 'Likely Phishing'
            ? `${channel} message flagged at ${riskScore}/100 due to ${paymentFlags.length > 0 ? 'payment/OTP solicitation, ' : ''}${urgencyFlags.length > 0 ? 'urgency pressure, ' : ''}and social-engineering phrasing.`
            : classification === 'Suspicious'
              ? `${channel} message shows moderate risk signals (${riskScore}/100). Verify the sender before taking action.`
              : `${channel} message exhibits normal conversational patterns with minimal fraud risk (${riskScore}/100).`,
        disclaimer:
          'Classification reflects statistical fraud patterns learned from SMS/social scam corpora and should be paired with human verification.',
        topFeatures: topFeatures.slice(0, 6),
        indicatorsTriggered,
        recommendations,
      },
    };
  }
}

export const mlEngine = new PhishNetMLEngine();
