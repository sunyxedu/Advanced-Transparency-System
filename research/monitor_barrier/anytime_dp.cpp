// Exact anytime DP in the dyadic run-partition model (types R and S(0)).
// usage: anytime_dp HMAX EPS_NUM EPS_DEN
#include <bits/stdc++.h>
using namespace std;
typedef long long ll;
struct St { int c, m0, mun; };
static ll DEN, NUM, CAP;
static inline ll lam(ll j) { return j * (j + 1) / 2; }
static inline ll lamLocal(ll j) { return max(lam(j), j + 1); }
struct Key { int j; ll s1, s2; bool operator==(const Key& o) const { return j == o.j && s1 == o.s1 && s2 == o.s2; } };
struct KH { size_t operator()(const Key& k) const { return (size_t)k.j * 1000003ULL ^ (size_t)(k.s1 * 0x9E3779B97F4A7C15ULL) ^ (size_t)(k.s2 * 0xC2B2AE3D27D4EB4FULL + 12345); } };
static unordered_map<Key, vector<St>, KH> memo;
static void prune(vector<St>& v) {
  sort(v.begin(), v.end(), [](const St& a, const St& b) { return tie(a.c, a.m0, a.mun) < tie(b.c, b.m0, b.mun); });
  vector<St> k;
  for (auto& s : v) {
    bool dom = false;
    for (auto& t : k) if (t.c <= s.c && t.m0 <= s.m0 && t.mun <= s.mun) { dom = true; break; }
    if (!dom) k.push_back(s);
  }
  v.swap(k);
}
static const vector<St>& sub(int j, ll s1, ll s2) {
  // normalise: an inner time needs den*L <= max(s1, s2 + num*Lambda(r)); Lambda(r) <= lam(j)
  s1 = min(s1, CAP); s2 = min(s2, CAP);
  ll lo = -NUM * lam(j) - 1; if (s2 < lo) s2 = lo;   // s2 so low it never helps
  if (s1 < -1) s1 = -1;
  Key key{j, s1, s2};
  auto it = memo.find(key);
  if (it != memo.end()) return it->second;
  vector<St> out;
  if (j == 0) { out.push_back({1, 1, 0}); return memo.emplace(key, out).first->second; }
  vector<St> A = sub(j - 1, s1, s2);
  for (auto& a : A) {
    ll flat = max(s1, s2 + NUM * lamLocal(j - 1)) - DEN * a.c;
    if (flat < 0) continue;
    ll t2 = s2 + NUM * j - DEN * a.c;
    vector<St> B = sub(j - 1, flat, t2);
    for (auto& b : B) {
      int mun = max(a.m0, b.mun);
      out.push_back({j + 1, j + 1 + mun, mun});
      out.push_back({a.c + b.c, 1 + max(a.m0, b.m0), mun});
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
    for (auto& s : r) if (DEN * s.c <= NUM * max(lam(h), (ll)h + 1)) if (best < 0 || s.m0 < best) best = s.m0;
    printf("h=%d merkle2=%lld best=%d ratio=%.3f per_h=%.2f states=%zu\n", h, lam(h + 1), best, best / (double)lam(h + 1), best / (double)h, memo.size());
    fflush(stdout);
  }
}
