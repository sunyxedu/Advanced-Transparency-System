// Suk-Zeng's gapped-anchor DP. Counts for all ordered pairs need one counter per previous endpoint.
#include <algorithm>
#include <array>
#include <cstdint>
#include <vector>

extern "C" int relay_anchor(const int* rank,int n,int width,int* output,int* direction) {
    if(n<1 || width<1 || width>n) return -1;
    try {
        std::vector<int> below(n,0);
        std::array<std::vector<int>,2> depth, pred;
        for(int s=0;s<2;++s) {depth[s].assign(n+1,0);pred[s].assign(n+1,-2);}
        for(int j=0;j<n;++j) {
            int count=0;
            for(int i=j-1;i>=0;--i) {
                int s=rank[i]>rank[j];
                int between=s ? below[i]-count : count-below[i];
                if(between>=width && depth[s][i]+1>depth[s][j]) {
                    depth[s][j]=depth[s][i]+1;pred[s][j]=i;
                }
                below[i]+=s;
                count+=!s;
            }
            for(int s=0;s<2;++s) if(depth[s][j]==0 && (s ? j-count : count)>=width) {
                depth[s][j]=1;pred[s][j]=-1;
            }
        }
        for(int s=0;s<2;++s) {
            depth[s][n]=1;pred[s][n]=-1;
            for(int i=0;i<n;++i) {
                int tail=s ? below[i] : n-1-i-below[i];
                if(tail>=width && depth[s][i]+1>depth[s][n]) {
                    depth[s][n]=depth[s][i]+1;pred[s][n]=i;
                }
            }
        }
        int s=depth[1][n]>depth[0][n], j=n;
        *direction=s;
        int blocks=depth[s][n];
        for(int k=blocks-1;k>=0;--k) {
            int i=pred[s][j];
            int u=i<0 ? (s?n:-1) : rank[i];
            int v=j==n ? (s?-1:n) : rank[j];
            output[4*k]=i+1;output[4*k+1]=j-1;
            output[4*k+2]=std::min(u,v)+1;output[4*k+3]=std::max(u,v)-1;
            j=i;
        }
        return blocks;
    } catch(...) {return -1;}
}
