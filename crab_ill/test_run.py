from tools.recon.dnsx import scan_dnsx
from tools.recon.passive_scan_crtsh import scan_crtsh
from tools.recon.passive_scan_rdap import scan_rdap
from tools.recon.passive_scan_whois import scan_whois
from tools.recon.asn import scan_asn_from_ips
from storage import append_jsonl, load_seen_domains

TEST_DOMAINS = ["example.com", "iana.org", "wikipedia.org"]
OUT_FILE = "output/test_results.jsonl"

seen = load_seen_domains(OUT_FILE)

for domain in TEST_DOMAINS:
    if domain in seen:
        print(f"Skipping {domain} (already saved)")
        continue

    dns_res = scan_dnsx(domain)
    asn_res = scan_asn_from_ips(dns_res["ips"])
    record = {
        "domain": domain,
        "dnsx": dns_res,
        "asn": asn_res,
        "crtsh": scan_crtsh(domain),
        "rdap": scan_rdap(domain),
        "whois": scan_whois(domain),
    }
    append_jsonl(OUT_FILE, record)
    print(f"Saved {domain} | active={dns_res['active']} | ips={dns_res['ips']}")
