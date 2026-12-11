// Corrected "anytime" DP in the dyadic run-partition model, doc semantics:
//   owner cost of an entry = 1 + sum over every REBUILT (cut) ancestor of (level+1); a split costs nothing.
// This matches docs/AUDITOR_FREE_MONITORING_BARRIER_2026_11_29.md (M(p) = sum over every segment that ever
// contained p) and research/monitor_barrier/forest.py ("owner checks every indexed node that ever contains it").
// The repo's anytime_dp.cpp instead charges "+1 per S node on a used path"; its optima are therefore not optima
// of the stated model. The budget mechanics (s1 flat / s2 sliding, Lam_local) are copied unchanged.
// usage: dp_doc HMAX EPS_NUM EPS_DEN
#include <bits/stdc++.h>
using namespace std;
typedef long long ll;
struct St { int c, m; };
static ll DEN, NUM, CAP;
static inline ll lam(ll j) { return j * (j + 1) / 2; }
static inline ll lamLocal(ll j) { return max(lam(j), j + 1); }
struct Key { int j; ll s1, s2; bool operator==(const Key& o) const { return j == o.j && s1 == o.s1 && s2 == o.s2; } };
struct KH { size_t operator()(const Key& k) const { return (size_t)k.j * 1000003ULL ^ (size_t)(k.s1 * 0x9E3779B97F4A7C15ULL) ^ (size_t)(k.s2 * 0xC2B2AE3D27D4EB4FULL + 12345); } };
static unordered_map<Key, vector<St>, KH> memo;
static void prune(vector<St>& v) {
  sort(v.begin(), v.end(), [](const St& a, const St& b) { return tie(a.c, a.m) < tie(b.c, b.m); });
  vector<St> k;
  for (auto& s : v) {
    bool dom = false;
    for (auto& t : k) if (t.c <= s.c && t.m <= s.m) { dom = true; break; }
    if (!dom) k.push_back(s);
  }
  v.swap(k);
}
static Key mk(int j, ll s1, ll s2) {
  s1 = min(s1, CAP); s2 = min(s2, CAP);
  ll lo = -NUM * lam(j) - 1; if (s2 < lo) s2 = lo;
  if (s1 < -1) s1 = -1;
  return Key{j, s1, s2};
}
static const vector<St>& sub(int j, ll s1, ll s2) {
  Key key = mk(j, s1, s2);
  auto it = memo.find(key);
  if (it != memo.end()) return it->second;
  vector<St> out;
  if (j == 0) { out.push_back({1, 1}); return memo.emplace(key, out).first->second; }
  vector<St> A = sub(j - 1, key.s1, key.s2);
  for (auto& a : A) {
    ll flat = max(key.s1, key.s2 + NUM * lamLocal(j - 1)) - DEN * a.c;
    if (flat < 0) continue;
    ll t2 = key.s2 + NUM * j - DEN * a.c;
    vector<St> B = sub(j - 1, flat, t2);
    for (auto& b : B) {
      out.push_back({j + 1, j + 1 + max(a.m, b.m)});   // R: rebuild; every entry in u pays level+1 once more
      out.push_back({a.c + b.c, max(a.m, b.m)});       // S: split; no owner cost
    }
  }
  prune(out);
  return memo.emplace(key, out).first->second;
}
int main(int argc, char** argv) {
  int hmax = atoi(argv[1]); NUM = atoll(argv[2]); DEN = atoll(argv[3]); NUM += DEN;
  for (int h = 2; h <= hmax; h++) {
    CAP = DEN * (3 * lam(h + 1) + 8);
    memo.clear();
    const vector<St>& r = sub(h, 0, 0);
    int best = -1;
    for (auto& s : r) if (DEN * s.c <= NUM * max(lam(h), (ll)h + 1)) if (best < 0 || s.m < best) best = s.m;
    printf("h=%d merkle2=%lld best=%d ratio=%.3f per_h=%.2f states=%zu\n", h, lam(h + 1), best, best / (double)lam(h + 1), best / (double)h, memo.size());
    fflush(stdout);
  }
}
