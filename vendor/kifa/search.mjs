// Each edge advances one observation. Its destination is the entire history
// needed to score the future, and its label is the symbol emitted by the path.
function result(node, expanded) {
  const cost = node.cost;
  const path = new Array(node.time);
  for (let pos = path.length - 1; pos >= 0; pos--) {
    path[pos] = node.label;
    node = node.previous;
  }
  return { path, cost, expanded };
}

export class NoPathError extends Error {
  constructor() {
    super("No state path can emit these observations");
    this.name = "NoPathError";
  }
}

function viterbi(graph, start) {
  let layer = new Map([[start.state, start]]);
  let expanded = 0;
  for (let time = 0; time < graph.length; time++) {
    const next = new Map();
    for (const node of layer.values()) {
      expanded++;
      for (const edge of graph.edges(time, node.state)) {
        const cost = node.cost + edge.cost;
        if (cost >= (next.get(edge.state)?.cost ?? Infinity)) continue;
        next.set(edge.state, { state: edge.state, label: edge.label, cost, time: time + 1, previous: node });
      }
    }
    if (!next.size) throw new NoPathError();
    layer = next;
  }
  let best;
  for (const node of layer.values()) {
    if (!best || node.cost < best.cost) best = node;
  }
  return result(best, expanded);
}

function precedes(a, b) {
  if (a.priority !== b.priority) return a.priority < b.priority;
  if (a.time !== b.time) return a.time > b.time;
  return a.serial < b.serial;
}

class MinHeap {
  items = [];

  push(node) {
    let i = this.items.length;
    this.items.push(node);
    while (i > 0) {
      const parent = Math.floor((i - 1) / 2);
      if (!precedes(node, this.items[parent])) break;
      this.items[i] = this.items[parent];
      i = parent;
    }
    this.items[i] = node;
  }

  pop() {
    const first = this.items[0];
    const tail = this.items.pop();
    if (this.items.length) {
      let i = 0;
      while (2 * i + 1 < this.items.length) {
        let child = 2 * i + 1;
        if (child + 1 < this.items.length && precedes(this.items[child + 1], this.items[child])) child++;
        if (!precedes(this.items[child], tail)) break;
        this.items[i] = this.items[child];
        i = child;
      }
      this.items[i] = tail;
    }
    return first;
  }
}

function bestFirst(graph, start, lowerBound) {
  const heap = new MinHeap();
  const best = [new Map([[start.state, start]])];
  let serial = 0;
  let expanded = 0;
  heap.push({ time: 0, node: start, priority: lowerBound(0), serial });
  while (heap.items.length) {
    const { node } = heap.pop();
    if (best[node.time].get(node.state) !== node) continue;
    if (node.time === graph.length) return result(node, expanded);
    expanded++;
    const time = node.time + 1;
    const next = best[time] ??= new Map();
    for (const edge of graph.edges(node.time, node.state)) {
      const cost = node.cost + edge.cost;
      if (cost >= (next.get(edge.state)?.cost ?? Infinity)) continue;
      const child = { state: edge.state, label: edge.label, cost, time, previous: node };
      next.set(edge.state, child);
      heap.push({ node: child, time, priority: cost + lowerBound(time), serial: ++serial });
    }
  }
  throw new NoPathError();
}

export function search(graph, method = "viterbi") {
  const start = { state: graph.start, cost: 0, time: 0, previous: null };
  if (method === "viterbi") return viterbi(graph, start);
  if (method === "dijkstra") return bestFirst(graph, start, () => 0);
  if (method === "astar") {
    const suffix = graph.suffixLowerBounds();
    return bestFirst(graph, start, time => suffix[time]);
  }
  throw new RangeError("method must be viterbi, dijkstra or astar");
}
