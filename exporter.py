#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Filename: exporter.py
Author: tccki
Date: 2025-08-05
Version: 1.0.0
Description: Prometheus exporter for Quic session metrics from api.quic.nz.

Copyright 2025 tccki.
Licensed under the MIT License.
"""

import os
import time
import logging
import requests
from datetime import datetime
from dateutil.parser import isoparse
from prometheus_client import start_http_server, Gauge

API_TOKEN = os.getenv("QUIC_API_TOKEN")
SERVICE_ID = os.getenv("QUIC_SERVICE_ID")
EXPORTER_PORT = int(os.getenv("EXPORTER_PORT", "64073"))
POLL_INTERVAL = int(os.getenv("POLL_INTERVAL", "60"))
BASE_URL = "https://api.quic.nz/v1"
HEADERS = {
    "accept": "application/json",
    "X-API-Key": API_TOKEN
}

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
)
logger = logging.getLogger("quic_exporter")

gauges = {
    'active_ipv4_prefix_length': Gauge('quic_active_ipv4_prefix_length', 'Active IPv4 prefix length'),
    'active_ipv6_prefix_length': Gauge('quic_active_ipv6_prefix_length', 'Active IPv6 prefix length'),
    'created_at': Gauge('quic_created_at', 'Session creation timestamp'),
    'last_radius_update': Gauge('quic_last_radius_update', 'Last RADIUS update timestamp'),
    'session_expires_at': Gauge('quic_session_expires_at', 'Session expiration timestamp'),
    'updated_at': Gauge('quic_updated_at', 'Session last updated timestamp'),
    'svc_datacap': Gauge('quic_svc_datacap', 'Data cap'),
    'svc_static_ipv4_prefix_length': Gauge('quic_svc_static_ipv4_prefix_length', 'Static IPv4 prefix length'),
    'svc_static_ipv6_prefix_length': Gauge('quic_svc_static_ipv6_prefix_length', 'Static IPv6 prefix length'),
    'ppp_acct_delay_time': Gauge('quic_ppp_acct_delay_time', 'Accounting delay time')
}

labels_metric = Gauge('quic_session_info', 'Static session info', [
    'active_ipv4_prefix',
    'active_ipv6_prefix',
    'session_type',
    'status',
    'svc_asid',
    'svc_entity_unique_id',
    'svc_entity',
    'svc_lfc',
    'svc_mac',
    'svc_password',
    'svc_routes',
    'svc_static_ipv4_prefix',
    'svc_static_ipv6_prefix',
    'svc_status',
    'svc_username',
    'ppp_acct_authentic',
    'ppp_acct_input_octets',
    'ppp_acct_output_octets',
    'ppp_acct_session_id',
    'ppp_acct_status_type',
    'ppp_acct_unique_session_id',
    'ppp_adsl_agent_circuit_id',
    'ppp_adsl_agent_remote_id',
    'ppp_auth_on',
    'ppp_called_station_id',
    'ppp_calling_station_id',
    'ppp_delegated_ipv6_prefix',
    'ppp_event_timestamp',
    'ppp_lfc',
    'ppp_link_layer_address',
    'ppp_nas_identifier',
    'ppp_nas_ip_address',
    'ppp_nas_port_id',
    'ppp_nas_port_type',
    'ppp_nas_port',
    'ppp_packet_source_address',
    'ppp_post_auth_result',
    'ppp_service_type',
    'ppp_user_name',
    'ppp_user_password'
])

def parse_iso8601(value):
    try:
        return isoparse(value).timestamp()
    except Exception as e:
        logger.warning(f"Failed to parse ISO8601 date: {value} | {e}")
        return 0.0

def extract_timestamp(val):
    if isinstance(val, dict) and '$date' in val:
        return parse_iso8601(val['$date'])
    if isinstance(val, str):
        return parse_iso8601(val)
    return 0.0

def get_service_id():
    try:
        resp = requests.get(f"{BASE_URL}/services", headers=HEADERS, timeout=10)
        resp.raise_for_status()
        service_ids = resp.json().get("serviceIds", [])
        return service_ids[0] if service_ids else None
    except Exception as e:
        logger.error(f"Failed to retrieve service ID: {e}")
        return None

def fetch_session(service_id):
    try:
        resp = requests.get(f"{BASE_URL}/session?service={service_id}", headers=HEADERS, timeout=10)
        resp.raise_for_status()
        return resp.json()
    except Exception as e:
        logger.error(f"Failed to fetch session data: {e}")
        return None

def collect_metrics():
    logger.info("Collecting metrics...")

    global SERVICE_ID
    if not SERVICE_ID:
        SERVICE_ID = get_service_id()
        if not SERVICE_ID:
            logger.critical("No service ID available. Exiting collection.")
            return

    data = fetch_session(SERVICE_ID)
    if not data:
        return

    try:
        svc = data.get('service', {})
        ppp = data.get('pppPayload', {})
        routes = svc.get('routes', [])
        created = extract_timestamp(data.get('createdAt'))
        updated = extract_timestamp(data.get('updatedAt'))
        last_radius = extract_timestamp(data.get('lastRadiusUpdate'))
        expires = extract_timestamp(data.get('sessionExpiresAt'))

        gauges['active_ipv4_prefix_length'].set(data.get('activeIPv4PrefixLength', 0))
        gauges['active_ipv6_prefix_length'].set(data.get('activeIPv6PrefixLength', 0))
        gauges['created_at'].set(created)
        gauges['last_radius_update'].set(last_radius)
        gauges['session_expires_at'].set(expires)
        gauges['updated_at'].set(updated)
        gauges['svc_datacap'].set(svc.get('datacap', 0))
        gauges['svc_static_ipv4_prefix_length'].set(svc.get('staticIPv4PrefixLength', 0))
        gauges['svc_static_ipv6_prefix_length'].set(svc.get('staticIPv6PrefixLength', 0))
        gauges['ppp_acct_delay_time'].set(ppp.get('acctDelayTime', 0))

        labels_metric.labels(
            active_ipv4_prefix=data.get('activeIPv4Prefix', ''),
            active_ipv6_prefix=data.get('activeIPv6Prefix', ''),
            session_type=data.get('sessionType', ''),
            status=data.get('status', ''),
            svc_asid=svc.get('asid', ''),
            svc_entity_unique_id=str(svc.get('entityUniqueId', '')),
            svc_entity=svc.get('entity', ''),
            svc_lfc=svc.get('lfc', ''),
            svc_mac=svc.get('mac', ''),
            svc_password=svc.get('password', ''),
            svc_routes=','.join(routes),
            svc_static_ipv4_prefix=svc.get('staticIPv4Prefix', ''),
            svc_static_ipv6_prefix=svc.get('staticIPv6Prefix', ''),
            svc_status=svc.get('status', ''),
            svc_username=svc.get('username', ''),
            ppp_acct_authentic=ppp.get('acctAuthentic', ''),
            ppp_acct_input_octets=ppp.get('acctInputOctets', ''),
            ppp_acct_output_octets=ppp.get('acctOutputOctets', ''),
            ppp_acct_session_id=ppp.get('acctSessionId', ''),
            ppp_acct_status_type=ppp.get('acctStatusType', ''),
            ppp_acct_unique_session_id=ppp.get('acctUniqueSessionId', ''),
            ppp_adsl_agent_circuit_id=ppp.get('adslAgentCircuitId', ''),
            ppp_adsl_agent_remote_id=ppp.get('adslAgentRemoteId', ''),
            ppp_auth_on=ppp.get('authOn', ''),
            ppp_called_station_id=ppp.get('calledStationId', ''),
            ppp_calling_station_id=ppp.get('callingStationId', ''),
            ppp_delegated_ipv6_prefix=ppp.get('delegatedIPv6Prefix', ''),
            ppp_event_timestamp=ppp.get('eventTimestamp', ''),
            ppp_lfc=ppp.get('lfc', ''),
            ppp_link_layer_address=ppp.get('linkLayerAddress', ''),
            ppp_nas_identifier=ppp.get('nasIdentifier', ''),
            ppp_nas_ip_address=ppp.get('nasIPAddress', ''),
            ppp_nas_port_id=ppp.get('nasPortId', ''),
            ppp_nas_port_type=ppp.get('nasPortType', ''),
            ppp_nas_port=ppp.get('nasPort', ''),
            ppp_packet_source_address=ppp.get('packetSourceAddress', ''),
            ppp_post_auth_result=ppp.get('postAuthResult', ''),
            ppp_service_type=ppp.get('serviceType', ''),
            ppp_user_name=ppp.get('userName', ''),
            ppp_user_password=ppp.get('userPassword', '')
        ).set(1)

        logger.info("Metrics successfully collected.")
    except Exception as e:
        logger.exception(f"Error processing session data: {e}")

if __name__ == "__main__":
    if not API_TOKEN:
        logger.critical("QUIC_API_TOKEN not set.")
        exit(1)

    logger.info(f"Starting Quic exporter on port {EXPORTER_PORT}")
    start_http_server(EXPORTER_PORT)

    while True:
        collect_metrics()
        time.sleep(POLL_INTERVAL)
