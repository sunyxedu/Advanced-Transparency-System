// General, same-prime syndrome inversion using FLINT's precomputed multipoint evaluator.
#include <flint/nmod_poly.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#define P UINT64_C(0xffffffff00000001)

static uint64_t mul(uint64_t a,uint64_t b){return (uint64_t)((__uint128_t)a*b%P);}
static uint64_t power(uint64_t a,uint64_t n){
    uint64_t r=1;
    while(n){if(n&1)r=mul(r,a);a=mul(a,a);n>>=1;}
    return r;
}
int flint_restore(const uint64_t* ids,const uint64_t* moments,size_t n,uint64_t* out){
    if (!n) return 0;
    if (sizeof(mp_limb_t)!=8 || n>INT32_MAX) return -1;
    mp_limb_t* storage=malloc(sizeof(mp_limb_t)*5*n);
    if(!storage)return -1;
    mp_limb_t *z=storage,*x=z+n,*num=x+n,*weights=num+n,*prefix=weights+n;
    uint64_t inverse=power(7,P-2);
    for (size_t i=0;i<n;++i){
        if(ids[i]>=P-1 || (i && ids[i]<=ids[i-1])){free(storage);return -1;}
        if(i && ids[i]==ids[i-1]+1){x[i]=mul(x[i-1],7);z[i]=mul(z[i-1],inverse);}
        else{x[i]=power(7,ids[i]);z[i]=power(inverse,ids[i]);}
    }
    nmod_poly_t d,s,v,dr;
    nmod_poly_init(d,P);nmod_poly_init(s,P);nmod_poly_init(v,P);nmod_poly_init(dr,P);
    nmod_poly_product_roots_nmod_vec(d,z,n);
    nmod_poly_fit_length(s,n);memcpy(s->coeffs,moments,n*sizeof(mp_limb_t));_nmod_poly_set_length(s,n);_nmod_poly_normalise(s);
    nmod_poly_mullow(v,d,s,n);nmod_poly_derivative(dr,d);
    mp_ptr* tree=_nmod_poly_tree_alloc(n);_nmod_poly_tree_build(tree,z,n,d->mod);
    _nmod_poly_evaluate_nmod_vec_fast_precomp(num,v->coeffs,v->length,(const mp_ptr*)tree,n,d->mod);
    _nmod_poly_evaluate_nmod_vec_fast_precomp(weights,dr->coeffs,dr->length,(const mp_ptr*)tree,n,d->mod);
    uint64_t total=1;
    for(size_t i=0;i<n;++i){prefix[i]=total;total=mul(total,weights[i]);}
    total=power(total,P-2);
    for(size_t i=n;i--;){
        out[i]=mul(mul(num[i],P-x[i]),mul(total,prefix[i]));total=mul(total,weights[i]);
    }
    _nmod_poly_tree_free(tree,n);nmod_poly_clear(d);nmod_poly_clear(s);nmod_poly_clear(v);nmod_poly_clear(dr);free(storage);return 0;
}
