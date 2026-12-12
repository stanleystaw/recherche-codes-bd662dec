#include <openssl/hmac.h>
#include <openssl/evp.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>

static unsigned char salt[20];
static int init(const char *hex) {
 if (!hex || strlen(hex)!=36) return 0;
 for(int i=0;i<18;i++){unsigned int b;if(sscanf(hex+2*i,"%2x",&b)!=1)return 0;if(i<16)salt[i]=(unsigned char)b;}
 salt[16]=0;salt[17]=0;salt[18]=0;salt[19]=4;return 1;
}
static void block4(const char *password,unsigned char out[20]){
 HMAC_CTX *ctx=HMAC_CTX_new(); unsigned char u[EVP_MAX_MD_SIZE],v[EVP_MAX_MD_SIZE]; unsigned int len;
 HMAC_Init_ex(ctx,password,(int)strlen(password),EVP_sha1(),NULL);
 HMAC_Update(ctx,salt,20); HMAC_Final(ctx,u,&len); memcpy(out,u,20);
 for(int k=1;k<1000;k++){
  HMAC_Init_ex(ctx,NULL,0,NULL,NULL); HMAC_Update(ctx,u,20); HMAC_Final(ctx,v,&len);
  for(int j=0;j<20;j++)out[j]^=v[j]; memcpy(u,v,20);
 }
 HMAC_CTX_free(ctx);
}
int main(int argc,char **argv){
 const char *data=getenv("CHECK_DATA"); if(!init(data)){fprintf(stderr,"Données de vérification invalides\n");return 1;}
 if(argc==3 && strcmp(argv[1],"--test")==0){unsigned char out[20];block4(argv[2],out);printf("%02x%02x\n",out[4],out[5]);return 0;}
 if(argc==2 && strcmp(argv[1],"--bench")==0){for(int i=0;i<2000;i++){char p[9];unsigned char out[20];snprintf(p,sizeof(p),"%08d",i);block4(p,out);}return 0;}
 if(argc!=3) return 2;
 int shard=atoi(argv[1]), part=atoi(argv[2]); if(shard<0||shard>=200||part<0||part>=4)return 3;
 unsigned int expected; if(sscanf(data+32,"%4x",&expected)!=1)return 4;
 char filename[64]; snprintf(filename,sizeof(filename),"candidates_%d.txt",part);
 FILE *f=fopen(filename,"w"); if(!f)return 5;
 int start=shard*500000+part*125000, end=start+125000;
 for(int n=start;n<end;n++){
  char code[9]; unsigned char out[20];snprintf(code,sizeof(code),"%08d",n); block4(code,out);
  if(out[4]==(expected>>8) && out[5]==(expected&255)) fprintf(f,"%s\n",code);
 }
 fclose(f);puts("Tranche terminée");return 0;
}
