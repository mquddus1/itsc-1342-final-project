# Mohammed Abdul Quddus - Final Project (Incident Response CTF)
import urllib.request
import json
import re
import csv
import io
import base64
import hashlib
from datetime import datetime

REPO_BASE_URL = 'https://raw.githubusercontent.com/profdan-dc/final-project/main/itsc-1342-cc/'

class IncidentInvestigator:
    def __init__(self, repo_base_url, analyst_badge_id):
        self.repo_base_url = repo_base_url.rstrip('/') + '/'
        self.analyst_badge_id = str(analyst_badge_id).strip()

    def fetch_file(self, filename):
        with urllib.request.urlopen(self.repo_base_url + filename) as response:
            return response.read().decode('utf-8')

    def stage1_find_user(self):
        evidence = json.loads(self.fetch_file('network_capture..json'))
        def strings(value):
            if isinstance(value, str):
                yield value
            elif isinstance(value, dict):
                for child in value.values():
                    yield from strings(child)
            elif isinstance(value, list):
                for child in value:
                    yield from strings(child)
        for text in strings(evidence):
            match = re.search(r'ssh-rsa\s+[A-Za-z0-9+/=]+\s+([\w.-]+)@sec-ops\.local\b', text)
            if match:
                return match.group(1)
        raise ValueError('No matching SSH key found')

    def stage2_decode_event(self, username):
        rows = csv.DictReader(io.StringIO(self.fetch_file('user_sessions.csv')))
        sessions = [row for row in rows if row['acct_handle'] == username]
        latest = max(sessions, key=lambda row: datetime.strptime(row['login_ts'], '%Y-%m-%d %H:%M:%S'))
        return base64.b64decode(latest['b64_blob']).decode('utf-8')

    def stage3_parse_log(self, event_id):
        for line in self.fetch_file('auth_server.log').splitlines():
            if re.search(r'\bref=' + re.escape(event_id) + r'(?=\s|$)', line):
                secret_key = re.search(r'\bpayload_id=(\S+)', line).group(1)
                stamp = re.search(r'^\[([^\]]+)\]', line).group(1)
                clean_date = datetime.strptime(stamp, '%b %d %Y %H:%M:%S').strftime('%Y-%m-%d')
                return secret_key, clean_date
        raise ValueError('Event not found')

    def stage4_generate_flag(self, username, event_id, secret_key, clean_date):
        raw = f'{username}|{event_id}|{secret_key}|{clean_date}|{self.analyst_badge_id}'
        return hashlib.sha256(raw.encode('utf-8')).hexdigest()

if __name__ == '__main__':
    my_badge_id = '100715437'
    inv = IncidentInvestigator(REPO_BASE_URL, my_badge_id)
    user = inv.stage1_find_user()
    evt = inv.stage2_decode_event(user)
    secret, date_str = inv.stage3_parse_log(evt)
    final_flag = inv.stage4_generate_flag(user, evt, secret, date_str)
    print(f'Analyst Badge ID : {my_badge_id}')
    print(f'Compromised User : {user}')
    print(f'Event Reference  : {evt}')
    print(f'Exfiltrated Key  : {secret} (Date: {date_str})')
    print(f'FINAL SHA256 FLAG: {final_flag}')
