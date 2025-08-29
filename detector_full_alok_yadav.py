
#!/usr/bin/env python3
# detector_full_alok_yadav.py
"""
Usage:
  python3 detector_full_alok_yadav.py <input_csv_path>
Input format:
  CSV with columns: record_id, Data_json  (Data_json is a JSON object as a string)
Output:
  CSV saved next to the script as redacted_output_alok_yadav.csv
  with columns: record_id, redacted_data_json, is_pii
"""

import csv, json, re, ast, sys, os
from typing import Dict, Any

# --------- Regex helpers ---------
RE_PHONE = re.compile(r'(?<!\d)(\d{10})(?!\d)')
RE_AADHAAR_COMPACT = re.compile(r'(?<!\d)(\d{12})(?!\d)')
RE_AADHAAR_SPACED = re.compile(r'(?<!\d)(\d{4})[ -]?(\d{4})[ -]?(\d{4})(?!\d)')
RE_PASSPORT = re.compile(r'(?i)\b([A-PR-WY][0-9]{7})\b')  # Indian: 1 letter + 7 digits
RE_UPI = re.compile(r'\b([a-zA-Z0-9.\-_]{2,})@([a-zA-Z]{2,})\b')
RE_EMAIL = re.compile(r'(?i)\b([A-Z0-9._%+-]+)@([A-Z0-9.-]+\.[A-Z]{2,})\b')
RE_IPV4 = re.compile(r'\b((?:\d{1,3}\.){3}\d{1,3})\b')
RE_PIN = re.compile(r'(?<!\d)(\d{6})(?!\d)')

def mask_phone(num: str) -> str:
    # keep first 2 and last 2 digits
    if len(num) == 10 and num.isdigit():
        return f"{num[:2]}{'X'*6}{num[-2:]}"
    return "[REDACTED_PHONE]"

def mask_aadhaar(s: str) -> str:
    digits = re.sub(r'\D', '', s)
    if len(digits) == 12:
        # show last 4
        return "XXXX XXXX " + digits[-4:]
    return "[REDACTED_AADHAAR]"

def mask_passport(p: str) -> str:
    p = p.strip()
    if re.fullmatch(r'(?i)[A-PR-WY][0-9]{7}', p):
        return p[0].upper() + "XXXXX" + p[-2:]
    return "[REDACTED_PASSPORT]"

def mask_upi(match_str: str) -> str:
    m = RE_UPI.search(match_str)
    if not m: 
        return "[REDACTED_UPI]"
    local, domain = m.group(1), m.group(2)
    keep = local[:2]
    return f"{keep}{'X'*max(0,len(local)-2)}@{domain}"

def mask_email(s: str) -> str:
    m = RE_EMAIL.search(s)
    if not m:
        return "[REDACTED_EMAIL]"
    local, domain = m.group(1), m.group(2)
    keep = local[:2]
    return f"{keep}{'X'*max(0, len(local)-2)}@{domain}"

def mask_name(full_name: str) -> str:
    # e.g., "John Smith" -> "JXXX SXXXX"
    parts = [p for p in re.split(r'\s+', full_name.strip()) if p]
    if len(parts) < 2:
        return full_name  # first or last name only; not treated as PII in isolation
    masked_parts = []
    for p in parts:
        if len(p) <= 1:
            masked_parts.append('X')
        else:
            masked_parts.append(p[0] + 'X'*(len(p)-1))
    return ' '.join(masked_parts)

def mask_address(addr: str) -> str:
    # Keep format but redact alphanumerics
    return re.sub(r'[A-Za-z0-9]', 'X', addr)

def parse_json(obj_str: str) -> Dict[str, Any]:
    # Try strict JSON then Python literal (to handle single quotes etc.)
    try:
        return json.loads(obj_str)
    except Exception:
        try:
            return ast.literal_eval(obj_str)
        except Exception:
            # As a last resort, try un-escaping quotes and load again
            s = obj_str.replace("'", '"')
            try:
                return json.loads(s)
            except Exception:
                return {}

def has_full_name(fields: Dict[str, Any]) -> bool:
    n = fields.get('name', '')
    if isinstance(n, str):
        if len([p for p in n.strip().split() if p]) >= 2:
            return True
    fn, ln = fields.get('first_name', ''), fields.get('last_name', '')
    if isinstance(fn, str) and isinstance(ln, str) and fn.strip() and ln.strip():
        return True
    return False

def is_email(s: str) -> bool:
    return bool(RE_EMAIL.search(s or ''))

def is_address_context(fields: Dict[str, Any]) -> bool:
    addr = fields.get('address', '')
    pin = str(fields.get('pin_code', '') or '')
    city = fields.get('city', '')
    # consider address context when address+pin or city+pin present
    pin_ok = bool(RE_PIN.fullmatch(pin)) if pin else False
    if isinstance(addr, str) and addr.strip() and pin_ok:
        return True
    if isinstance(city, str) and city.strip() and pin_ok:
        return True
    return False

def is_device_or_ip(fields: Dict[str, Any]) -> bool:
    ip = fields.get('ip_address', '')
    dev = fields.get('device_id', '')
    ip_ok = bool(RE_IPV4.search(ip or ''))
    dev_ok = isinstance(dev, str) and bool(dev.strip())
    return ip_ok or dev_ok

def detect_standalone_pii(fields: Dict[str, Any]) -> Dict[str, bool]:
    flags = {
        'phone': False,
        'aadhaar': False,
        'passport': False,
        'upi': False,
    }
    # phone
    for k in ('phone','contact'):
        v = str(fields.get(k, '') or '')
        if RE_PHONE.search(v):
            flags['phone'] = True
    # aadhaar
    v = str(fields.get('aadhar','') or fields.get('aadhaar','') or '')
    if RE_AADHAAR_SPACED.search(v) or RE_AADHAAR_COMPACT.search(v):
        flags['aadhaar'] = True
    # passport
    v = str(fields.get('passport','') or '')
    if RE_PASSPORT.search(v):
        flags['passport'] = True
    # upi
    v = str(fields.get('upi_id','') or '')
    if RE_UPI.search(v):
        flags['upi'] = True
    return flags

def detect_combinatorial_count(fields: Dict[str, Any]) -> int:
    c = 0
    if has_full_name(fields):
        c += 1
    if is_email(str(fields.get('email','') or '')):
        c += 1
    if is_address_context(fields):
        c += 1
    if is_device_or_ip(fields):
        c += 1
    return c

def redact_fields(fields: Dict[str, Any], standalone_flags: Dict[str, bool], combo_active: bool) -> Dict[str, Any]:
    red = dict(fields)  # shallow copy
    # Standalone redaction
    if standalone_flags.get('phone'):
        for k in ('phone','contact'):
            v = str(fields.get(k, '') or '')
            m = RE_PHONE.search(v)
            if m:
                red[k] = v.replace(m.group(1), mask_phone(m.group(1)))
    if standalone_flags.get('aadhaar'):
        for k in ('aadhar','aadhaar'):
            v = str(fields.get(k, '') or '')
            if v:
                red[k] = mask_aadhaar(v)
    if standalone_flags.get('passport'):
        v = str(fields.get('passport', '') or '')
        if v:
            red['passport'] = mask_passport(v)
    if standalone_flags.get('upi'):
        v = str(fields.get('upi_id', '') or '')
        if v:
            # only mask the local part; keep domain
            m = RE_UPI.search(v)
            red['upi_id'] = mask_upi(v) if m else "[REDACTED_UPI]"
    # Combinatorial redaction only if combo_active is True
    if combo_active:
        # name
        if 'name' in red and isinstance(red['name'], str) and red['name'].strip():
            red['name'] = mask_name(red['name'])
        else:
            # build from first/last if present
            fn, ln = red.get('first_name'), red.get('last_name')
            if isinstance(fn, str) and isinstance(ln, str) and fn.strip() and ln.strip():
                red['first_name'] = mask_name(fn)
                red['last_name'] = mask_name(ln)
        # email
        if 'email' in red and isinstance(red['email'], str) and red['email'].strip():
            red['email'] = mask_email(red['email'])
        # address context
        if 'address' in red and isinstance(red['address'], str) and red['address'].strip():
            red['address'] = mask_address(red['address'])
        # ip address
        if 'ip_address' in red and isinstance(red['ip_address'], str) and red['ip_address'].strip():
            ip = red['ip_address']
            red['ip_address'] = RE_IPV4.sub('[REDACTED_IP]', ip)
        # device id
        if 'device_id' in red and isinstance(red['device_id'], str) and red['device_id'].strip():
            red['device_id'] = '[REDACTED_DEVICE]'
    return red

def main():
    if len(sys.argv) < 2:
        print("Usage: python3 detector_full_alok_yadav.py <input_csv_path>")
        sys.exit(1)
    in_path = sys.argv[1]
    out_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'redacted_output_alok_yadav.csv')
    with open(in_path, newline='', encoding='utf-8') as f, open(out_path, 'w', newline='', encoding='utf-8') as g:
        reader = csv.DictReader(f)
        fieldnames = ['record_id', 'redacted_data_json', 'is_pii']
        writer = csv.DictWriter(g, fieldnames=fieldnames)
        writer.writeheader()
        for row in reader:
            record_id = row.get('record_id') or row.get('Record_id') or row.get('id') or ''
            data_json_raw = row.get('Data_json') or row.get('data_json') or row.get('json') or '{}'
            fields = parse_json(data_json_raw)
            standalone_flags = detect_standalone_pii(fields)
            combo_count = detect_combinatorial_count(fields)
            is_pii = any(standalone_flags.values()) or (combo_count >= 2)
            redacted_fields = redact_fields(fields, standalone_flags, combo_count >= 2)
            # IMPORTANT: per rules, do NOT redact emails/names etc when combo_count < 2
            redacted_str = json.dumps(redacted_fields, ensure_ascii=False)
            writer.writerow({'record_id': record_id, 'redacted_data_json': redacted_str, 'is_pii': str(bool(is_pii))})
    print(f"Saved: {out_path}")

if __name__ == '__main__':
    main()
