import os,sys,hashlib,hmac
b=bytes.fromhex(os.environ["CHECK_DATA"])
salt,verifier=b[:16],b[16:]
shard=int(sys.argv[1])
start=shard*100000
with open("candidates.txt", "w") as out:
 for n in range(start,start+100000):
  code=f"{n:07d}"
  k=hashlib.pbkdf2_hmac("sha1",code.encode(),salt,1000,66)
  if hmac.compare_digest(k[64:66],verifier): out.write(code+"\n")
print("Tranche terminée")
