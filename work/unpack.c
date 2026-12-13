#include <stdint.h>
#include <string.h>
typedef struct { const unsigned char* p; unsigned rem, val; int bad; } bitstream;
static inline unsigned take(bitstream *s,int n){
    while(s->rem<n){
        if(!s->p){s->bad=1;return 0;}
        s->val=(s->val<<8)|*--s->p;
        s->rem+=8;
    }
    s->rem-=n;
    return (s->val>>s->rem)&((1u<<n)-1);
}
__declspec(dllexport) int decode(const unsigned char *src, unsigned sz, unsigned char *dest, unsigned cap){
    uint32_t raw,off;
    if(sz<272||memcmp(src,"CRILAYLA",8))return -1;
    memcpy(&raw,src+8,4);memcpy(&off,src+12,4);
    if(cap<256||raw!=cap-256||off!=sz-272)return -2;
    memcpy(dest,src+sz-256,256);
    bitstream s={src+off+16,0,0,0};
    unsigned at=cap;
    while(at>256){
        if(s.p<src+8||s.bad)return -3;
        if(!take(&s,1)){dest[--at]=(unsigned char)take(&s,8);continue;}
        unsigned d=take(&s,13)+3, len=3;
        if(d>cap-at)return -4;
        for(unsigned width=2;;width=width==2?3:width==3?5:8){
            if(s.p<=src+8)return -5;
            unsigned add=take(&s,width);
            len+=add;
            if(len>at-256)return -6;
            if(add!=(1u<<width)-1)break;
        }
        for(;len;len--){at--;dest[at]=dest[at+d];}
    }
    return s.p>=src+16&&!s.bad?0:-7;
}
