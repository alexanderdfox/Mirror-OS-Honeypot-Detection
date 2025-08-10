import os
import platform
import subprocess
import socket
import time
import uuid
import re

def check_cpu_vendor():
	try:
		if platform.system() == "Linux":
			with open("/proc/cpuinfo") as f:
				cpuinfo = f.read()
			if any(vendor in cpuinfo for vendor in ["QEMU", "VirtualBox", "VMware", "KVM"]):
				return True, "Suspicious CPU vendor string detected."
		elif platform.system() == "Darwin":
			output = subprocess.check_output(["sysctl", "-n", "machdep.cpu.brand_string"]).decode()
			if any(vendor in output for vendor in ["VirtualBox", "VMware", "QEMU"]):
				return True, "Suspicious CPU vendor string detected."
		elif platform.system() == "Windows":
			output = subprocess.check_output("wmic cpu get name", shell=True).decode()
			if any(vendor in output for vendor in ["VirtualBox", "VMware", "QEMU", "KVM"]):
				return True, "Suspicious CPU vendor string detected."
	except:
		pass
	return False, "CPU vendor appears normal."

def check_mac_address():
	mac = ':'.join(re.findall('..', '%012x' % uuid.getnode()))
	suspicious_prefixes = ["00:05:69", "00:0C:29", "00:1C:14", "00:50:56"]  # VMware MACs
	if any(mac.startswith(prefix.lower()) for prefix in suspicious_prefixes):
		return True, f"Suspicious MAC vendor: {mac}"
	return False, f"MAC vendor: {mac}"

def latency_test():
	start = time.time()
	socket.gethostbyname("google.com")
	elapsed = (time.time() - start) * 1000
	if elapsed > 300:  # ms threshold
		return True, f"High DNS resolution latency: {elapsed:.2f} ms"
	return False, f"DNS resolution latency: {elapsed:.2f} ms"

def env_check():
	fake_signals = []
	hostname = socket.gethostname()
	if hostname.lower() in ["sandbox", "analysis", "mirror", "honeypot"]:
		fake_signals.append(f"Suspicious hostname: {hostname}")
	if os.environ.get("USERNAME", "").lower() in ["lab", "analyst", "test"]:
		fake_signals.append(f"Suspicious username: {os.environ.get('USERNAME')}")
	return (len(fake_signals) > 0, "; ".join(fake_signals) if fake_signals else "Environment appears normal.")

def routing_check():
	try:
		output = subprocess.check_output("traceroute -m 2 google.com", shell=True, stderr=subprocess.DEVNULL).decode()
		hops = output.strip().split("\n")
		if len(hops) <= 2:
			return True, "Unusually short traceroute path — possible traffic redirection."
	except:
		pass
	return False, "Routing path length appears normal."

if __name__ == "__main__":
	checks = [
		("CPU Vendor", check_cpu_vendor),
		("MAC Address", check_mac_address),
		("Latency", latency_test),
		("Environment Vars", env_check),
		("Routing", routing_check),
	]

	print("=== Mirror OS / Honeypot Detection ===\n")
	suspicious = False
	for name, func in checks:
		result, message = func()
		print(f"[{name}] {message}")
		if result:
			suspicious = True

	print("\nResult:", "⚠️ Possible Honeypot/Mirror OS detected!" if suspicious else "✅ No strong signs of Mirror OS detected.")
