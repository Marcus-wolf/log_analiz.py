import urllib.request
import json
import re
import csv
import time
from collections import Counter, defaultdict
from datetime import datetime
import matplotlib.pyplot as plt

# 0. GeoIP funksiyası: IP-nin ölkə, şəhər və provayderini tapır
geo_cache = {}

def get_geoip(ip):
    if ip in geo_cache:
        return geo_cache[ip]
    try:
        api_url = f"http://ip-api.com/json/{ip}?fields=status,country,city,isp"
        with urllib.request.urlopen(api_url, timeout=5) as resp:
            data = json.loads(resp.read().decode("utf-8"))
        if data.get("status") == "success":
            result = (
                data.get("country", "Naməlum"),
                data.get("city", "Naməlum"),
                data.get("isp", "Naməlum")
            )
        else:
            result = ("Naməlum", "Naməlum", "Naməlum")
    except Exception:
        result = ("Xəta", "Xəta", "Xəta")

    geo_cache[ip] = result
    time.sleep(1.5)  # Pulsuz limit: dəqiqədə 45 sorğu
    return result

# 1. 10,000 sətirlik Apache access loglarını çəkirik
url = "https://raw.githubusercontent.com/elastic/examples/master/Common%20Data%20Formats/apache_logs/apache_logs"
print("İnternetdən 10,000 sətirlik loglar yüklənir...")

with urllib.request.urlopen(url) as response:
    raw_data = response.read().decode("utf-8", errors="ignore")

lines = raw_data.splitlines()
print(f"Cəmi {len(lines)} sətir log yükləndi.\n")

# 2. Regex şablonları: IP, tarix və HTTP status kodu
ip_pattern = re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}\b")
time_pattern = re.compile(r"\[(\d{2}/[A-Z][a-z]{2}/\d{4}:\d{2}:\d{2}:\d{2})")
status_pattern = re.compile(r'"\s(\d{3})\s')

error_lines = []
ips_found = []
status_counts = Counter()
ip_times = defaultdict(list)

for line in lines:
    status_match = status_pattern.search(line)
    if not status_match:
        continue

    status_code = status_match.group(1)
    if status_code.startswith(("4", "5")):
        error_lines.append(line)
        status_counts[status_code] += 1

        ips = ip_pattern.findall(line)
        time_match = time_pattern.search(line)

        if ips and time_match:
            ip = ips[0]
            ips_found.append(ip)
            dt = datetime.strptime(time_match.group(1), "%d/%b/%Y:%H:%M:%S")
            ip_times[ip].append(dt)

ip_counts = Counter(ips_found)

print(f"Ümumi xətalı (4xx/5xx) log sayı: {len(error_lines)}")
print("\n=== STATUS KODLARI ÜZRƏ SAY ===")
for code, count in status_counts.most_common():
    print(f"Status {code} -> {count} dəfə")

print("\n=== ƏN ÇOX XƏTA YARADAN TOP 5 IP ===")
top_5_ips = ip_counts.most_common(5)
top_5_labels = []
top_5_values = []

for ip, count in top_5_ips:
    country, city, isp = get_geoip(ip)
    print(f"IP: {ip} ({country}, {city} | {isp}) -> {count} dəfə")
    top_5_labels.append(f"{ip}\n({country})")
    top_5_values.append(count)

# 3. VAXT ANALİZİ + GEOIP
print("\n=== VAXT ANALİZİ (60 saniyədə 3+ xəta / Şübhəli Burst) ===")
suspicious_records = []

for ip, times in ip_times.items():
    if len(times) < 3:
        continue

    times.sort()

    for i in range(len(times)):
        window_count = 1
        for j in range(i + 1, len(times)):
            diff_seconds = (times[j] - times[i]).total_seconds()
            if diff_seconds <= 60:
                window_count += 1
            else:
                break

        if window_count >= 3:
            start_time_str = times[i].strftime("%Y-%m-%d %H:%M:%S")
            total_errors = ip_counts[ip]
            country, city, isp = get_geoip(ip)

            print(f"DİQQƏT! IP: {ip} [{country}, {city}] -> {start_time_str} | 60 san.: {window_count} | Ümumi: {total_errors}")
            suspicious_records.append([ip, country, city, isp, start_time_str, window_count, total_errors])
            break

if not suspicious_records:
    print("60 saniyədə 3+ xəta yaradan IP tapılmadı.")

# 4. Nəticələri report.csv faylına yazırıq
with open("report.csv", mode="w", newline="", encoding="utf-8") as file:
    writer = csv.writer(file)
    writer.writerow(["IP_Unvani", "Olke", "Seher", "Provayder_ISP", "Baslangic_Vaxti", "60_Saniyede_Xeta_Sayi", "Umumi_Xeta_Sayi"])
    writer.writerows(suspicious_records)

print("\nHesabat uğurla 'report.csv' faylına yazıldı!")

# 5. MATPLOTLIB QRAFİKLƏRİ (Top 5 IP və HTTP Xəta Kodları)
fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(13, 5))
fig.suptitle("Apache Log Analizi: Top 5 IP və HTTP Xəta Kodları", fontsize=14, fontweight="bold")

# Sol qrafik: Top 5 IP
bars1 = ax1.bar(top_5_labels, top_5_values, color="#e74c3c")
ax1.set_title("Ən çox xəta yaradan Top 5 IP")
ax1.set_ylabel("Xəta sayı")
ax1.tick_params(axis="x", labelsize=8)
for bar in bars1:
    yval = bar.get_height()
    ax1.text(bar.get_x() + bar.get_width() / 2, yval + 0.5, int(yval), ha="center", va="bottom", fontsize=9)

# Sağ qrafik: HTTP status kodları
status_labels = [code for code, _ in status_counts.most_common()]
status_values = [count for _, count in status_counts.most_common()]
bars2 = ax2.bar(status_labels, status_values, color="#3498db")
ax2.set_title("HTTP Xəta Kodlarının Paylanması (4xx / 5xx)")
ax2.set_xlabel("Status kodu")
ax2.set_ylabel("Say")
for bar in bars2:
    yval = bar.get_height()
    ax2.text(bar.get_x() + bar.get_width() / 2, yval + 0.5, int(yval), ha="center", va="bottom", fontsize=9)

plt.tight_layout()
plt.savefig("log_analysis.png", dpi=150)
print("Qrafik 'log_analysis.png' faylına yadda saxlanıldı!")
plt.show()
