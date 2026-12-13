#!/usr/bin/env python3
"""Armadilha defensiva (honeypot): arquivo-isca falso. Se alguem
mexer nele, registra IP/hora e alerta o dono. Nao ataca ninguem."""
import time, sys
class Armadilha:
    def __init__(self): self.isca="senhas.txt (FALSO)"; self.registro=[]
    def tocaram(self,ip="127.0.0.1",quem="desconhecido"):
        self.registro.append({"ip":ip,"quem":quem,"hora":time.time(),"alerta":"mexeu na isca"})
        return "ALERTA: mexeram no arquivo-isca, registrado"
def teste():
    checks=[]
    for i in range(100):
        a=Armadilha(); r=a.tocaram(ip=f"203.0.113.{i}")
        checks.append((f"alerta {i}","ALERTA" in r and len(a.registro)==1))
    for n,ok in checks:
        if not ok: print("FALHOU -",n)
    print(f"OK - {sum(o for _,o in checks)}/{len(checks)} verificacoes aprovadas")
    return 0 if all(o for _,o in checks) else 1
if __name__=='__main__':
    if '--teste' in sys.argv: sys.exit(teste())
    print(Armadilha().tocaram())
