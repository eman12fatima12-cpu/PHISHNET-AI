export type ThreatClassification = 'Likely Safe' | 'Suspicious' | 'Likely Phishing';

export type ScannerModuleType = 'email' | 'url' | 'website' | 'message';

export interface UserProfile {
  id: number;
  email: string;
  fullName: string;
  role: string;
  organization: string;
  createdAt: string;
}

export interface FeatureAttribution {
  feature: string;
  label: string;
  contribution: number; // positive pushes toward phishing, negative toward safe
  value: string;
  category: 'lexical' | 'semantic' | 'structural' | 'security' | 'behavioral';
}

export interface ExplainableReport {
  riskScore: number; // 0-100
  confidence: number; // 0-100
  classification: ThreatClassification;
  modelEnsemble: string;
  summary: string;
  disclaimer: string;
  topFeatures: FeatureAttribution[];
  indicatorsTriggered: string[];
  recommendations: string[];
}

export interface TfidfTokenInspection {
  token: string;
  tf: number;
  idf: number;
  tfidfScore: number;
  lrWeight: number;
  contribution: number;
  direction: 'phishing' | 'safe' | 'neutral';
}

export interface ExtractedLinkRisk {
  url: string;
  domain: string;
  riskScore: number;
  classification: ThreatClassification;
}

export interface EmailHeaderChecks {
  replyToMismatch: boolean;
  suspiciousSenderDomain: boolean;
  displayNameSpoof: boolean;
  notes: string[];
}

export interface EmailAnalysisResult {
  id: number;
  subject: string;
  sender: string;
  bodyPreview: string;
  bodyFull?: string;
  extractedLinks: string[];
  extractedLinkRisks?: ExtractedLinkRisk[];
  urgencySignals: string[];
  impersonationSignals: string[];
  tfidfTokens?: TfidfTokenInspection[];
  headerChecks?: EmailHeaderChecks;
  emailStats?: {
    wordCount: number;
    charCount: number;
    uppercaseRatio: number;
    linkCount: number;
  };
  explanation: ExplainableReport;
  createdAt: string;
}

export type BatchEmailQueueItemStatus = 'queued' | 'scanning' | 'completed' | 'error';

export interface BatchEmailInputItem {
  subject?: string;
  sender?: string;
  replyTo?: string;
  content: string;
}

export interface BatchEmailQueueItem {
  queueId: string;
  sourceName: string;
  subject: string;
  sender: string;
  replyTo: string;
  content: string;
  status: BatchEmailQueueItemStatus;
  result?: EmailAnalysisResult;
  error?: string;
}

export interface BatchEmailAnalyzeResponse {
  results: Array<{ index: number; result: EmailAnalysisResult }>;
  errors: Array<{ index: number; error: string }>;
}

export interface UrlAnalysisResult {
  id: number;
  url: string;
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
  explanation: ExplainableReport;
  createdAt: string;
}

export interface BulkUrlScanRow {
  index: number;
  input: string;
  normalizedUrl: string;
  valid: boolean;
  error?: string;
  domain: string;
  subdomain: string;
  protocol: string;
  hasIpAddress: boolean;
  urlLength: number;
  subdomainCount: number;
  suspiciousCharsCount: number;
  entropy: number;
  suspiciousTld: boolean;
  hasPunycode: boolean;
  brandImpersonation: string | null;
  keywordsDetected: string[];
  signaturesMatched: string[];
  riskScore: number;
  confidence: number;
  classification: ThreatClassification;
  explanation?: ExplainableReport;
  resultId?: number;
  createdAt: string;
}

export interface BulkUrlAnalyzeResponse {
  results: BulkUrlScanRow[];
  summary: {
    total: number;
    validCount: number;
    invalidCount: number;
    phishingCount: number;
    suspiciousCount: number;
    safeCount: number;
    avgRiskScore: number;
  };
}

export interface TlsCertificateSummary {
  checked: boolean;
  httpsEnabled: boolean;
  valid: boolean | null;
  issuer: string | null;
  subject: string | null;
  validFrom: string | null;
  validTo: string | null;
  daysRemaining: number | null;
  note: string;
}

export interface WebsiteAssessmentResult {
  id: number;
  url: string;
  domain: string;
  httpsEnabled: boolean;
  tlsSummary: TlsCertificateSummary;
  domainPatterns: string[];
  riskIndicators: Array<{
    indicator: string;
    severity: 'low' | 'medium' | 'high';
    detail: string;
  }>;
  explanation: ExplainableReport;
  createdAt: string;
}

export interface MessageAnalysisResult {
  id: number;
  channel: string;
  messagePreview: string;
  impersonationFlags: string[];
  paymentFlags: string[];
  urgencyFlags: string[];
  offerFlags: string[];
  explanation: ExplainableReport;
  createdAt: string;
}

export interface HistoryRecord {
  id: number;
  moduleType: ScannerModuleType;
  referenceId: number;
  targetSummary: string;
  department?: string;
  classification: ThreatClassification;
  riskScore: number;
  confidence: number;
  topFeatures: FeatureAttribution[];
  createdAt: string;
}

export interface ThreatIndicatorEntry {
  id: number;
  indicator: string;
  indicatorType: string;
  severity: 'low' | 'medium' | 'high' | 'critical';
  weight: number;
  category: string;
  occurrences: number;
  lastSeen: string;
}

export interface ModelEvaluationMetrics {
  id: string;
  name: string;
  module: string;
  algorithm: string;
  datasetSource: string;
  trainSamples: number;
  testSamples: number;
  accuracy: number;
  precision: number;
  recall: number;
  f1Score: number;
  confusionMatrix: {
    tp: number;
    fp: number;
    tn: number;
    fn: number;
  };
  topGlobalFeatures: Array<{ feature: string; weight: number }>;
}

export interface DsaGraphNode {
  id: string;
  label: string;
  category: string;
  weight: number;
  degree: number;
}

export interface DsaGraphEdge {
  source: string;
  target: string;
  weight: number;
}

export interface DsaSnapshot {
  hashMapStats: {
    size: number;
    loadFactor: number;
    sampleBuckets: ThreatIndicatorEntry[];
  };
  priorityQueueAlerts: Array<{
    id: number;
    moduleType: ScannerModuleType;
    targetSummary: string;
    riskScore: number;
    classification: ThreatClassification;
    createdAt: string;
  }>;
  requestQueueRecent: Array<{
    jobId: string;
    moduleType: ScannerModuleType;
    status: string;
    durationMs: number;
    timestamp: string;
  }>;
  historyStackTop: HistoryRecord[];
  threatGraph: {
    nodes: DsaGraphNode[];
    edges: DsaGraphEdge[];
  };
  complexities: Array<{
    structure: string;
    role: string;
    timeComplexity: string;
    spaceComplexity: string;
  }>;
}

export interface SecurityReportRecord {
  id: number;
  title: string;
  reportType: string;
  dateFrom: string;
  dateTo: string;
  totalScanned: number;
  phishingCount: number;
  suspiciousCount: number;
  safeCount: number;
  averageRiskScore: number;
  createdAt: string;
}

export interface DashboardOverview {
  totals: {
    totalScans: number;
    phishingDetected: number;
    suspiciousDetected: number;
    safeAnalyzed: number;
    avgRiskScore: number;
  };
  byModule: Array<{
    module: string;
    phishing: number;
    suspicious: number;
    safe: number;
  }>;
  timeline: Array<{
    date: string;
    phishing: number;
    suspicious: number;
    safe: number;
  }>;
  recentHistory: HistoryRecord[];
  priorityAlerts: Array<{
    id: number;
    moduleType: ScannerModuleType;
    targetSummary: string;
    riskScore: number;
    classification: ThreatClassification;
    createdAt: string;
  }>;
  insights: string[];
}

export interface AwarenessProgressItem {
  lessonId: string;
  completed: boolean;
  quizScore: number;
  quizTotal: number;
  updatedAt: string;
}

export interface ThreatAnalyticsResponse {
  windowDays: number | 'all';
  moduleFilter: 'all' | ScannerModuleType;
  summary: {
    totalScans: number;
    phishingCount: number;
    suspiciousCount: number;
    safeCount: number;
    phishingRate: number;
    suspiciousRate: number;
    safeRate: number;
    avgRiskScore: number;
    topAttackedDepartment: string;
  };
  trends: Array<{
    date: string;
    phishing: number;
    suspicious: number;
    safe: number;
    total: number;
    avgRiskScore: number;
    phishingRate: number;
  }>;
  classificationRates: Array<{
    classification: ThreatClassification;
    count: number;
    rate: number;
    color: string;
  }>;
  vectorRates: Array<{
    module: string;
    moduleType: ScannerModuleType;
    total: number;
    phishing: number;
    suspicious: number;
    safe: number;
    phishingRate: number;
    suspiciousRate: number;
    safeRate: number;
  }>;
  departmentStats: Array<{
    department: string;
    total: number;
    phishing: number;
    suspicious: number;
    safe: number;
    attackRate: number;
    avgRiskScore: number;
  }>;
}

export interface SimulationAttemptRecord {
  id: number;
  scenarioId: string;
  selectedVerdict: 'phishing' | 'legitimate';
  isCorrect: boolean;
  cluesSpotted: number;
  cluesTotal: number;
  difficulty: 'Beginner' | 'Intermediate' | 'Advanced';
  createdAt: string;
}

export interface SimulationStatsResponse {
  attempts: SimulationAttemptRecord[];
  summary: {
    totalAttempts: number;
    correctCount: number;
    accuracyRate: number;
    scenariosCompleted: number;
    totalCluesSpotted: number;
  };
}


