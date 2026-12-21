import type {
  DsaGraphEdge,
  DsaGraphNode,
  HistoryRecord,
  ScannerModuleType,
  ThreatClassification,
  ThreatIndicatorEntry,
} from '../../src/types/phishnet.ts';

// 1. HASH MAP: O(1) average lookup/update for known threat indicators
export class ThreatIndicatorHashMap {
  private buckets = new Map<string, ThreatIndicatorEntry>();

  upsert(entry: ThreatIndicatorEntry): void {
    this.buckets.set(entry.indicator, entry);
  }

  get(indicator: string): ThreatIndicatorEntry | undefined {
    return this.buckets.get(indicator);
  }

  has(indicator: string): boolean {
    return this.buckets.has(indicator);
  }

  size(): number {
    return this.buckets.size;
  }

  entries(): ThreatIndicatorEntry[] {
    return Array.from(this.buckets.values());
  }
}

// 2. FIFO QUEUE: O(1) amortized enqueue/dequeue using head pointer
export interface QueuedAnalysisJob {
  jobId: string;
  moduleType: ScannerModuleType;
  status: 'completed' | 'queued';
  durationMs: number;
  timestamp: string;
}

export class AnalysisRequestQueue {
  private items: QueuedAnalysisJob[] = [];
  private head = 0;

  enqueue(job: QueuedAnalysisJob): void {
    this.items.push(job);
    // Keep bounded telemetry window of 40 jobs
    if (this.items.length - this.head > 40) {
      this.head++;
      if (this.head > 20) {
        this.items = this.items.slice(this.head);
        this.head = 0;
      }
    }
  }

  dequeue(): QueuedAnalysisJob | undefined {
    if (this.head >= this.items.length) return undefined;
    const item = this.items[this.head];
    this.head++;
    return item;
  }

  snapshot(): QueuedAnalysisJob[] {
    return this.items.slice(this.head).reverse();
  }
}

// 3. PRIORITY QUEUE (Binary Max-Heap): O(log n) push/pop for high-risk alert triage
export interface PrioritizedAlert {
  id: number;
  moduleType: ScannerModuleType;
  targetSummary: string;
  riskScore: number;
  classification: ThreatClassification;
  createdAt: string;
}

export class AlertPriorityQueue {
  private heap: PrioritizedAlert[] = [];

  push(alert: PrioritizedAlert): void {
    this.heap.push(alert);
    this.bubbleUp(this.heap.length - 1);
  }

  pop(): PrioritizedAlert | undefined {
    if (this.heap.length === 0) return undefined;
    const max = this.heap[0];
    const end = this.heap.pop()!;
    if (this.heap.length > 0) {
      this.heap[0] = end;
      this.sinkDown(0);
    }
    return max;
  }

  topK(k: number): PrioritizedAlert[] {
    if (k <= 0 || this.heap.length === 0) return [];
    const clone = new AlertPriorityQueue();
    clone.heap = this.heap.slice();
    const results: PrioritizedAlert[] = [];
    while (results.length < k && clone.heap.length > 0) {
      const next = clone.pop();
      if (next) results.push(next);
    }
    return results;
  }

  private bubbleUp(idx: number): void {
    while (idx > 0) {
      const parentIdx = (idx - 1) >> 1;
      if (this.heap[parentIdx].riskScore >= this.heap[idx].riskScore) break;
      const tmp = this.heap[parentIdx];
      this.heap[parentIdx] = this.heap[idx];
      this.heap[idx] = tmp;
      idx = parentIdx;
    }
  }

  private sinkDown(idx: number): void {
    const len = this.heap.length;
    while (true) {
      const left = (idx << 1) + 1;
      const right = left + 1;
      let largest = idx;
      if (left < len && this.heap[left].riskScore > this.heap[largest].riskScore) {
        largest = left;
      }
      if (right < len && this.heap[right].riskScore > this.heap[largest].riskScore) {
        largest = right;
      }
      if (largest === idx) break;
      const tmp = this.heap[idx];
      this.heap[idx] = this.heap[largest];
      this.heap[largest] = tmp;
      idx = largest;
    }
  }
}

// 4. STACK (LIFO): O(1) amortized push/pop for recent analyst history trace
export class AnalysisHistoryStack {
  private stack: HistoryRecord[] = [];
  private head = 0;

  push(record: HistoryRecord): void {
    this.stack.push(record);
    if (this.stack.length - this.head > 50) {
      this.head++;
      if (this.head > 25) {
        this.stack = this.stack.slice(this.head);
        this.head = 0;
      }
    }
  }

  pop(): HistoryRecord | undefined {
    if (this.stack.length <= this.head) return undefined;
    return this.stack.pop();
  }

  peekTop(limit = 8): HistoryRecord[] {
    const start = Math.max(this.head, this.stack.length - limit);
    return this.stack.slice(start).reverse();
  }
}

// 5. GRAPH (Adjacency List + BFS): O(V + E) threat indicator co-occurrence graph (bounded size)
const MAX_GRAPH_NODES = 200;

export class ThreatIndicatorGraph {
  private adjacency = new Map<string, Map<string, number>>();
  private nodeMeta = new Map<string, { label: string; category: string; weight: number }>();

  nodeCount(): number {
    return this.adjacency.size;
  }

  addNode(id: string, label: string, category: string, weight: number): void {
    if (!this.adjacency.has(id)) {
      if (this.adjacency.size >= MAX_GRAPH_NODES) return;
      this.adjacency.set(id, new Map());
    }
    this.nodeMeta.set(id, { label, category, weight });
  }

  addCoOccurrence(source: string, target: string): void {
    if (source === target) return;
    if (!this.adjacency.has(source)) {
      if (this.adjacency.size >= MAX_GRAPH_NODES) return;
      this.addNode(source, source, 'Observed', 0.6);
    }
    if (!this.adjacency.has(target)) {
      if (this.adjacency.size >= MAX_GRAPH_NODES) return;
      this.addNode(target, target, 'Observed', 0.6);
    }
    const sMap = this.adjacency.get(source)!;
    const tMap = this.adjacency.get(target)!;
    sMap.set(target, (sMap.get(target) || 0) + 1);
    tMap.set(source, (tMap.get(source) || 0) + 1);
  }

  bfsCluster(startNodeId: string): string[] {
    if (!this.adjacency.has(startNodeId)) return [];
    const visited = new Set<string>([startNodeId]);
    const queue: string[] = [startNodeId];
    let head = 0;

    while (head < queue.length) {
      const current = queue[head++];
      const neighbors = this.adjacency.get(current);
      if (!neighbors) continue;
      for (const neighbor of neighbors.keys()) {
        if (!visited.has(neighbor)) {
          visited.add(neighbor);
          queue.push(neighbor);
        }
      }
    }
    return queue;
  }

  toSerializable(): { nodes: DsaGraphNode[]; edges: DsaGraphEdge[] } {
    const nodes: DsaGraphNode[] = [];
    const topIds = new Set<string>();

    for (const [id, neighbors] of this.adjacency.entries()) {
      if (nodes.length >= 14) break;
      const meta = this.nodeMeta.get(id) || { label: id, category: 'Observed', weight: 0.5 };
      nodes.push({
        id,
        label: meta.label,
        category: meta.category,
        weight: meta.weight,
        degree: neighbors.size,
      });
      topIds.add(id);
    }

    const edges: DsaGraphEdge[] = [];
    const seenEdges = new Set<string>();

    for (const id of topIds) {
      const neighbors = this.adjacency.get(id);
      if (!neighbors) continue;
      for (const [target, weight] of neighbors.entries()) {
        if (!topIds.has(target)) continue;
        const edgeKey = id < target ? `${id}::${target}` : `${target}::${id}`;
        if (!seenEdges.has(edgeKey)) {
          seenEdges.add(edgeKey);
          edges.push({ source: id, target, weight });
        }
      }
    }

    return { nodes, edges };
  }
}

// 6. BINARY SEARCH: O(log n) search over risk-sorted analysis history with trace
export interface BinarySearchStep {
  step: number;
  low: number;
  high: number;
  mid: number;
  midRiskScore: number;
  targetSummary: string;
  decision: 'found_boundary' | 'go_right' | 'go_left';
}

export function binarySearchHistoryByMinRisk(
  records: HistoryRecord[],
  minRiskScore: number
): {
  sortedCount: number;
  comparisons: number;
  steps: BinarySearchStep[];
  matches: HistoryRecord[];
} {
  const sorted = [...records].sort((a, b) => a.riskScore - b.riskScore);
  const steps: BinarySearchStep[] = [];
  let low = 0;
  let high = sorted.length - 1;
  let firstMatchIdx = sorted.length;

  while (low <= high) {
    const mid = (low + high) >> 1;
    const midScore = sorted[mid].riskScore;
    if (midScore >= minRiskScore) {
      firstMatchIdx = mid;
      steps.push({
        step: steps.length + 1,
        low,
        high,
        mid,
        midRiskScore: midScore,
        targetSummary: sorted[mid].targetSummary,
        decision: 'go_left',
      });
      high = mid - 1;
    } else {
      steps.push({
        step: steps.length + 1,
        low,
        high,
        mid,
        midRiskScore: midScore,
        targetSummary: sorted[mid].targetSummary,
        decision: 'go_right',
      });
      low = mid + 1;
    }
  }

  const matches = firstMatchIdx < sorted.length ? sorted.slice(firstMatchIdx).reverse() : [];
  return {
    sortedCount: sorted.length,
    comparisons: steps.length,
    steps,
    matches,
  };
}

export const DSA_COMPLEXITIES = [
  {
    structure: 'Hash Map (ThreatIndicatorHashMap)',
    role: 'Instant lookup & frequency updates for known phishing indicators',
    timeComplexity: 'O(1) average lookup/insert',
    spaceComplexity: 'O(K) for K indicators',
  },
  {
    structure: 'FIFO Queue (AnalysisRequestQueue)',
    role: 'Sequential ingestion & dispatch of incoming scan jobs',
    timeComplexity: 'O(1) amortized enqueue/dequeue',
    spaceComplexity: 'O(Q) bounded job window',
  },
  {
    structure: 'Priority Queue (AlertPriorityQueue)',
    role: 'Max-heap surfacing highest-risk phishing alerts to SOC triage',
    timeComplexity: 'O(log N) push/pop, O(1) peek',
    spaceComplexity: 'O(N) alert heap',
  },
  {
    structure: 'Stack (AnalysisHistoryStack)',
    role: 'LIFO inspection trail of most recent analyst scan results',
    timeComplexity: 'O(1) push/pop/peek',
    spaceComplexity: 'O(H) recent history window',
  },
  {
    structure: 'Adjacency Graph (ThreatIndicatorGraph)',
    role: 'Co-occurrence network linking urgency, spoofing, and URL anomalies',
    timeComplexity: 'O(V + E) BFS cluster traversal',
    spaceComplexity: 'O(V + E) adjacency list',
  },
  {
    structure: 'Binary Search (Risk Threshold Lookup)',
    role: 'Logarithmic threshold search over risk-sorted historical records',
    timeComplexity: 'O(log N) search',
    spaceComplexity: 'O(1) auxiliary space',
  },
];
