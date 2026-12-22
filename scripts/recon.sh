#!/bin/bash
# Reconhecimento básico — uso: ./recon.sh <IP_ALVO>
ALVO=${1:?"Uso: $0 <IP_ALVO>"}
echo "[*] Host ativo?"
ping -c 2 "$ALVO"
echo "[*] Portas comuns:"
nmap -p 21,22,80,139,445,3306 -sV "$ALVO"
echo "[*] Usuários SMB (se houver):"
enum4linux -U "$ALVO" 2>/dev/null | head -n 30
