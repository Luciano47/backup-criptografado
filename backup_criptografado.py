#!/usr/bin/env python3
"""Backup criptografado com rastreio: guarda arquivo cifrado (Fortaleza)
e registra cada acesso (quem, quando, IP) num historico."""
import hashlib, hmac, os, json, time, base64, sys
def chave(senha,salt): return hashlib.pbkdf2_hmac('sha256',senha.encode(),salt,200000,64)
def cifrar(senha,dados):
    salt=os.urandom(16); k=chave(senha,salt)
    fluxo=b''.join(hmac.new(k[:32],salt+i.to_bytes(4,'big'),hashlib.sha256).digest() for i in range(len(dados)//32+1))
    ct=bytes(a^b for a,b in zip(dados,fluxo))
    tag=hmac.new(k[32:],salt+ct,hashlib.sha256).digest()
    return base64.b64encode(salt+tag+ct).decode()
def decifrar(senha,pacote):
    raw=base64.b64decode(pacote); salt,tag,ct=raw[:16],raw[16:48],raw[48:]
    k=chave(senha,salt)
    if not hmac.compare_digest(tag,hmac.new(k[32:],salt+ct,hashlib.sha256).digest()):
        raise ValueError("senha errada ou arquivo adulterado")
    fluxo=b''.join(hmac.new(k[:32],salt+i.to_bytes(4,'big'),hashlib.sha256).digest() for i in range(len(ct)//32+1))
    return bytes(a^b for a,b in zip(ct,fluxo))
class Backup:
    def __init__(self,senha): self.senha=senha; self.pacote=None; self.rastreio=[]
    def guardar(self,dados,quem="dono",ip="127.0.0.1"):
        self.pacote=cifrar(self.senha,dados)
        self.rastreio.append({"acao":"guardar","quem":quem,"ip":ip,"hora":time.time()})
    def abrir(self,senha,quem="dono",ip="127.0.0.1"):
        try:
            d=decifrar(senha,self.pacote)
            self.rastreio.append({"acao":"abrir-ok","quem":quem,"ip":ip,"hora":time.time()}); return d
        except Exception:
            self.rastreio.append({"acao":"abrir-negado","quem":quem,"ip":ip,"hora":time.time()}); raise
def teste():
    checks=[]
    for i in range(50):
        b=Backup(f"senha-{i}"); b.guardar(f"arquivo {i}".encode())
        checks.append((f"volta {i}",b.abrir(f"senha-{i}")==f"arquivo {i}".encode()))
    for i in range(50):
        b=Backup("certa"); b.guardar(b"segredo")
        try: b.abrir("errada",quem="intruso",ip=f"203.0.113.{i}"); ok=False
        except Exception: ok=any(r["acao"]=="abrir-negado" for r in b.rastreio)
        checks.append((f"rastreia {i}",ok))
    for n,ok in checks:
        if not ok: print("FALHOU -",n)
    print(f"OK - {sum(o for _,o in checks)}/{len(checks)} verificacoes aprovadas")
    return 0 if all(o for _,o in checks) else 1
if __name__=='__main__':
    if '--teste' in sys.argv: sys.exit(teste())
    b=Backup("troque-esta-senha"); b.guardar(b"meu backup"); print(b.abrir("troque-esta-senha"))
