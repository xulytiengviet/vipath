# ViPath LV4S v0.3.1 — Ternary Graph Inference
Vietnamese diacritic restoration and spelling correction, developed in the CVNSS4.0 / KiFa ecosystem (Long Ngo).

## Run
Node.js >=22; no npm dependencies. `npm test`.
`node cli.mjs correct --demo "toi dang hoc teing viet"`
`node cli.mjs plain train.txt "me mua ca o cho"`
`node cli.mjs cvss --demo "toiy dagp hocr tizb vidf"`

## Four stages
1. Candidate lattice: strict CVN/CVSS inverse candidates with re-encoding, tone-only, plain or correction mode. Correction permits one insertion, deletion, substitution or adjacent transposition in the folded ASCII form (>=3 letters), with edit penalty; unknown fallback and protected terms retained. No arbitrary conversion of CVSS codes. Candidate/edge/slot budgets fail explicitly.
2. Smoothed bidirectional bigram + lexical + co-occurrence + edit costs. Default soft scoring; optional hard threshold falls back to full lattice if disconnected. Layered BFS-style forward/backward reachability removes dead nodes. Trit scan per slot: -1 dead, 0 reachable literal/OOV, +1 reachable lexicon/oracle. Balanced trit symbol metadata encodes Base27 alphabet a-z plus space, index minus 13; this is a ViPath representation, not a claim of B27 wire-format interoperability. Trit mask does not represent probabilities.
3. Log-domain Forward–Backward, normalized posterior and partition agreement; optional two actual Node workers. Serial default for short inputs; L1/L2 run sequentially in this version, no GPU or native trit accelerator.
4. KiFa Viterbi (default), A* (suffix minimum edge costs), Dijkstra; exact base Top-K DP; optional phrase segmentation and external batch context ranker rerank only retained Top-K. Bellman–Ford/Floyd–Warshall bounded audit oracles compare cost, not necessarily tied paths. No global optimality claim for neural reranking.

## Provenance
- CVNSS4.0 converter byte-identical Git blob 1d9d336bf19d8aa59807761cf02f99f35718748e, [Bila-G2P](https://github.com/xulytiengviet/bila-g2p/blob/main/docs/sdk/converter.js), Apache-2.0 license copied.
- KiFa search byte-identical Git blob b4011f2dde8f8214f5b5a980280ff702d57a16c2, [KiFa](https://github.com/xulytiengviet/kifa/blob/main/src/search.js), MIT license copied.
- [B27 alphabet reference](https://github.com/xulytiengviet/B27/blob/main/FORMAT_SPEC.md).

## Verification and limits
Test suite uses fixed seed 20261208, 200 small lattices, exhaustive 243 paths each, five solvers, posterior marginals, CVN/CVSS collisions, typo examples, workers, and hash integrity. Demo corpus has 32 training sentences; demonstrations are not held-out accuracy. No Vcorplus full corpus, Vinkey 5-gram, trained neural checkpoint, automatic casing, word insertion/deletion, or complete Vietnamese grammar yet. Context score is co-occurrence, not semantic understanding. Spelling may be ambiguous; retain Top-K and review low-confidence changes. Candidate generation can miss rare words; no hard-pruning accuracy guarantee. Punctuation preserved but the language model can cross punctuation boundaries. Parallel performance not established. Use strict modes and protectedTerms for identifiers and proper names.

## Recovery philosophy (LV4S-R)
Reed–Solomon-inspired structured redundancy, uncertainty-aware adaptive list recovery and optional GF(256) parity sidecar filtering. No algebraic RS decoder or QR compatibility claim. See [Vietnamese algorithm description and API](docs/RECOVERY.md). Run `npm test` for both suites.
