// Exact capacity with and without node sharing (nested schedules), see exact_share.py for the model.
// usage: share_dp BMAX      prints G_forest(L,M) and G_share(L,M) on request lines "L M" from stdin
#include <bits/stdc++.h>
using namespace std;
typedef unsigned long long u64;
static const u64 CAP = 1ULL << 62;
static int BM;
static inline int w(u64 s) { int b = 0; u64 x = s - 1; while (x) { b++; x >>= 1; } return b + 1; }
static inline u64 sat(u64 a, u64 b) { u64 c = a + b; return c > CAP ? CAP : c; }
// G[share][L][M]; T[L][M][d][c] only for the sharing model
static vector<vector<u64>> G0, G1;
static vector<u64> T; // index (((L*(BM+1))+M)*(D+1)+d)*(BM+1)+c
static int D, CM;
static inline u64& Tt(int L, int M, int d, int c) { return T[((((size_t)L * (BM + 1)) + M) * (D + 1) + d) * (CM + 1) + c]; }
int main(int argc, char** argv) {
  BM = atoi(argv[1]); D = argc > 2 ? atoi(argv[2]) : 20; CM = 2 * BM;
  G0.assign(BM + 1, vector<u64>(BM + 1, 0)); G1 = G0;
  T.assign((size_t)(BM + 1) * (BM + 1) * (D + 1) * (CM + 1), 0);
  // forest model
  for (int M = 1; M <= BM; M++) for (int L = 1; L <= BM; L++) {
    u64 best = sat(1, G0[L - 1][M]);
    for (int c = 2; c <= min(L, M); c++) {
      u64 m = min(sat(G0[L][M - c], 1), (u64)1 << min(c - 1, 61));
      if (m >= 2) best = max(best, sat(m, G0[L - c][M]));
    }
    G0[L][M] = best;
  }
  // sharing model: M ascending, L ascending
  vector<vector<u64>> V;
  for (int M = 1; M <= BM; M++) for (int L = 1; L <= BM; L++) {
    // T(L,M,d,c): single structure, >=2 entries, sp>=d, cost<=c
    // FULL options: omega = weight, sp = omega-1
    for (int om = 2; om <= M; om++) {
      u64 S = min(sat(G1[L][M - om], 1), (u64)1 << min(om - 1, 61));
      if (S < 2) continue;
      for (int d = 0; d <= min(D, om - 1); d++) for (int c = om; c <= CM; c++) Tt(L, M, d, c) = max(Tt(L, M, d, c), S);
    }
    // SHARE options with depth dp >= 1, a members, each paying dp + a - 1
    for (int dp = 1; dp <= D; dp++) {
      // V[a][sigma] for increasing a; M' depends on a, so recompute per a (members built with M' = M - dp - (a-1))
      for (int a = 2; dp + a - 1 <= M; a++) {
        int Mp = M - dp - (a - 1);
        if (Mp < 1) break;
        // sequence DP over members
        vector<u64> cur(CM + 1, 0), nxt(CM + 1, 0); vector<char> okc(CM + 1, 0), okn(CM + 1, 0);
        okc[0] = 1;
        bool any = true;
        for (int i = 0; i < a && any; i++) {
          fill(nxt.begin(), nxt.end(), 0); fill(okn.begin(), okn.end(), 0); any = false;
          for (int sg = 0; sg <= L; sg++) if (okc[sg]) {
            int Lr = L - sg;                       // live budget while this member is being built
            if (Lr < 1) continue;
            int cmax = (i == a - 1) ? CM - sg : Lr; // earlier members stay live; the last is consumed at once
            for (int c = 2; c <= cmax; c++) {
              u64 t = Tt(Lr, Mp, dp, c);
              if (t < 2) continue;
              u64 v = sat(cur[sg], t);
              if (!okn[sg + c] || v > nxt[sg + c]) { nxt[sg + c] = v; okn[sg + c] = 1; any = true; }
            }
          }
          swap(cur, nxt); swap(okc, okn);
        }
        if (!any) continue;
        for (int sg = 0; sg <= CM; sg++) if (okc[sg]) {
          int C = sg - (a - 1) * dp;
          if (C < 1) C = 1;
          if (C > CM) continue;
          for (int d = 0; d <= dp; d++) for (int c = C; c <= CM; c++) Tt(L, M, d, c) = max(Tt(L, M, d, c), cur[sg]);
        }
      }
    }
    u64 best = sat(1, G1[L - 1][M]);
    for (int c = 2; c <= L; c++) { u64 m = Tt(L, M, 0, c); if (m >= 2) best = max(best, sat(m, G1[L - c][M])); }
    G1[L][M] = best;
  }
  int L, M;
  while (scanf("%d %d", &L, &M) == 2) {
    if (L == 0) { // print minimal balanced budgets for each h
      for (int h = 2; h <= M; h++) {
        int b0 = -1, b1 = -1;
        for (int B = 1; B <= BM; B++) { if (b0 < 0 && G0[B][B] >= (1ULL << h)) b0 = B; if (b1 < 0 && G1[B][B] >= (1ULL << h)) b1 = B; }
        printf("h=%d balanced forest=%d share=%d\n", h, b0, b1);
      }
    } else printf("%d %d forest=%llu share=%llu\n", L, M, G0[L][M], G1[L][M]);
  }
}
