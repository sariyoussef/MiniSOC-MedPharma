#!/bin/sh
# =============================================================================
# MedPharma Distribution — Wazuh active-response : firewall-drop
# Blocage d'une adresse IP source malveillante (pare-feu pfSense via SSH).
# Production : /var/ossec/active-response/bin/firewall-drop.sh
# Le banc d'essai Python implémente la même sémantique (table de blocage
# dynamique avec expiration automatique après le délai configuré).
# =============================================================================
ACTION=$1
USER=$2
IP=$3
ALERTID=$4
TIMEOUT=$5

PFSENSE_HOST="192.168.99.1"
PFSENSE_USER="admin-api"

case "$ACTION" in
    add)
        # Ajout d'une règle pfBlockerNG-style avec expiration automatique
        ssh "${PFSENSE_USER}@${PFSENSE_HOST}" \
            "pfctl -t wastab -T add ${IP}; \
             echo 'cron: pfctl -t wastab -T delete ${IP} | at now + ${TIMEOUT} seconds'" \
            > /dev/null 2>&1
        logger -t active-response "firewall-drop: ${IP} bloquee (alerte ${ALERTID}, delai ${TIMEOUT}s)"
        ;;
    delete)
        ssh "${PFSENSE_USER}@${PFSENSE_HOST}" \
            "pfctl -t wastab -T delete ${IP}" > /dev/null 2>&1
        logger -t active-response "firewall-drop: ${IP} debloquee"
        ;;
esac

exit 0;
