import os
import sys
import subprocess
import json
import datetime
import ctypes
import platform
import threading
import argparse

try:
    import tkinter as tk
    from tkinter import messagebox, filedialog
    from tkinter import ttk
    tkinter_available = True
except ImportError:
    tkinter_available = False

# Enable ANSI escape sequences on Windows console
if platform.system() == "Windows":
    os.system('color')

class Colors:
    HEADER = '\033[95m'
    BLUE = '\033[94m'
    CYAN = '\033[96m'
    GREEN = '\033[92m'
    YELLOW = '\033[93m'
    RED = '\033[91m'
    END = '\033[0m'
    BOLD = '\033[1m'
    UNDERLINE = '\033[4m'

def print_header(text):
    print(f"\n{Colors.HEADER}{Colors.BOLD}=== {text} ==={Colors.END}")

def print_status(check_name, status, details=""):
    if status == "PASS":
        print(f"[{Colors.GREEN}PASS{Colors.END}] {Colors.BOLD}{check_name}{Colors.END} - {details}")
    elif status == "WARNING":
        print(f"[{Colors.YELLOW}WARN{Colors.END}] {Colors.BOLD}{check_name}{Colors.END} - {details}")
    else:
        print(f"[{Colors.RED}FAIL{Colors.END}] {Colors.BOLD}{check_name}{Colors.END} - {details}")

def run_ps_cmd(cmd):
    """Executes a PowerShell command and returns the output."""
    try:
        result = subprocess.run(
            ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", cmd],
            capture_output=True, text=True, check=True
        )
        return result.stdout.strip()
    except Exception:
        return None

def is_admin():
    """Checks if the current process has administrative privileges."""
    try:
        return ctypes.windll.shell32.IsUserAnAdmin() != 0
    except Exception:
        return False

def audit_firewall():
    print_header("Auditing Windows Firewall")
    # Query firewall status using PowerShell
    cmd = "Get-NetFirewallProfile | Select-Object Name, Enabled | ConvertTo-Json"
    output = run_ps_cmd(cmd)
    
    if not output:
        print_status("Firewall Service Status", "FAIL", "Could not query Firewall profiles.")
        return {"status": "FAIL", "profiles": {}}
    
    try:
        profiles_data = json.loads(output)
        # Handle single vs list return in JSON
        if isinstance(profiles_data, dict):
            profiles_data = [profiles_data]
            
        all_enabled = True
        profile_statuses = {}
        for profile in profiles_data:
            name = profile.get("Name", "Unknown")
            enabled = profile.get("Enabled", False)
            profile_statuses[name] = "Enabled" if enabled else "Disabled"
            if not enabled:
                all_enabled = False
                print_status(f"Firewall Profile: {name}", "FAIL", "Profile is DISABLED.")
            else:
                print_status(f"Firewall Profile: {name}", "PASS", "Profile is active.")
                
        if all_enabled:
            return {"status": "PASS", "profiles": profile_statuses}
        else:
            return {"status": "FAIL", "profiles": profile_statuses}
    except Exception as e:
        print_status("Firewall Parsing", "WARNING", f"Failed to parse firewall profiles: {e}")
        return {"status": "WARNING", "error": str(e)}

def audit_antivirus():
    print_header("Auditing Antivirus & Endpoint Protection")
    cmd = "Get-MpComputerStatus | Select-Object AntivirusEnabled, RealTimeProtectionEnabled | ConvertTo-Json"
    output = run_ps_cmd(cmd)
    
    if not output:
        print_status("Antivirus Service Status", "WARNING", "Could not query Windows Defender status. Ensure service is running.")
        return {"status": "WARNING", "details": "Defender query failed"}
        
    try:
        data = json.loads(output)
        av_enabled = data.get("AntivirusEnabled", False)
        rt_enabled = data.get("RealTimeProtectionEnabled", False)
        
        status = "PASS"
        details = []
        if av_enabled:
            print_status("Antivirus Protection", "PASS", "Antivirus is enabled.")
        else:
            print_status("Antivirus Protection", "FAIL", "Antivirus is disabled.")
            status = "FAIL"
            
        if rt_enabled:
            print_status("Real-time Protection", "PASS", "Real-time scanning is active.")
        else:
            print_status("Real-time Protection", "FAIL", "Real-time scanning is disabled.")
            status = "FAIL"
            
        return {
            "status": status,
            "antivirus_enabled": av_enabled,
            "realtime_protection_enabled": rt_enabled
        }
    except Exception as e:
        print_status("Antivirus Parsing", "WARNING", f"Failed to parse antivirus response: {e}")
        return {"status": "WARNING", "error": str(e)}

def audit_disk_encryption():
    print_header("Auditing Disk Encryption (BitLocker)")
    cmd = "Get-BitLockerVolume -MountPoint C: | Select-Object VolumeStatus, ProtectionStatus | ConvertTo-Json"
    output = run_ps_cmd(cmd)
    
    if not output:
        print_status("BitLocker C:", "FAIL", "Unable to retrieve BitLocker details (requires Admin rights).")
        return {"status": "FAIL", "details": "Query failed. Try running as Administrator."}
        
    try:
        data = json.loads(output)
        vol_status = data.get("VolumeStatus", "Unknown")
        prot_status = data.get("ProtectionStatus", 0)
        
        # ProtectionStatus 1 = On, 0 = Off
        if prot_status == 1:
            print_status("BitLocker Protection", "PASS", f"Volume is encrypted. Status: {vol_status}")
            return {"status": "PASS", "volume_status": vol_status, "protection_status": "On"}
        else:
            print_status("BitLocker Protection", "FAIL", f"Volume protection is OFF. Volume Status: {vol_status}")
            return {"status": "FAIL", "volume_status": vol_status, "protection_status": "Off"}
    except Exception as e:
        print_status("BitLocker Parsing", "WARNING", f"Failed to parse BitLocker data: {e}")
        return {"status": "WARNING", "error": str(e)}

def audit_lock_timeout():
    print_header("Auditing Screen Lock Timeout")
    
    # Query screen saver timeout
    cmd_timeout = "Get-ItemProperty -Path 'HKCU:\\Control Panel\\Desktop' -Name ScreenSaveTimeOut -ErrorAction SilentlyContinue | Select-Object -ExpandProperty ScreenSaveTimeOut"
    cmd_secure = "Get-ItemProperty -Path 'HKCU:\\Control Panel\\Desktop' -Name ScreenSaverIsSecure -ErrorAction SilentlyContinue | Select-Object -ExpandProperty ScreenSaverIsSecure"
    
    timeout_raw = run_ps_cmd(cmd_timeout)
    secure_raw = run_ps_cmd(cmd_secure)
    
    timeout_seconds = int(timeout_raw) if timeout_raw and timeout_raw.isdigit() else None
    saver_secure = secure_raw.strip() == "1" if secure_raw else False
    
    status = "PASS"
    details = ""
    
    if timeout_seconds is None:
        print_status("Screen Lock Timeout", "WARNING", "Screen Saver timeout registry key not set (no default timeout enforced).")
        status = "WARNING"
        details = "Screen Saver timeout key not found"
    else:
        minutes = timeout_seconds / 60
        if timeout_seconds <= 300:
            print_status("Screen Lock Timeout", "PASS", f"Timeout is set to {minutes:.1f} minutes ({timeout_seconds}s).")
        else:
            print_status("Screen Lock Timeout", "FAIL", f"Timeout is set to {minutes:.1f} minutes. Target is <= 5 minutes.")
            status = "FAIL"
            
    if saver_secure:
        print_status("Screen Lock Password Requirement", "PASS", "Password required upon screen wake.")
    else:
        print_status("Screen Lock Password Requirement", "FAIL", "Password NOT required upon screen wake.")
        status = "FAIL"
        
    return {
        "status": status,
        "timeout_seconds": timeout_seconds,
        "password_required_on_wake": saver_secure
    }

def run_manual_checklist():
    print_header("Manual Policy & Physical Audit Checklist")
    print(f"{Colors.BLUE}Please answer the following physical security and governance questions (y/n):{Colors.END}")
    
    questions = [
        ("Are employee access credentials (passwords) kept off sticky notes or plain sight?", "password_hygiene"),
        ("Are physical client records and confidential papers stored in locked drawers?", "physical_data_protection"),
        ("Is Guest Wi-Fi network active and strictly isolated from corporate resources?", "network_isolation"),
        ("Are business backups stored in a secure offline/immutable location?", "backup_integrity"),
        ("Is there an employee offboarding system to immediately revoke system access?", "offboarding_governance")
    ]
    
    responses = {}
    for question, key in questions:
        while True:
            ans = input(f" - {question} ").strip().lower()
            if ans in ['y', 'yes', 'n', 'no']:
                res = "YES" if ans in ['y', 'yes'] else "NO"
                responses[key] = res
                break
            print(f"{Colors.YELLOW}Please enter 'y' or 'n'.{Colors.END}")
            
    print(f"\n{Colors.GREEN}Manual checklist completed successfully.{Colors.END}")
    return responses

def save_reports(results):
    timestamp = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
    json_filename = f"security_audit_{timestamp}.json"
    md_filename = f"security_audit_{timestamp}.md"
    
    # Save JSON Report
    with open(json_filename, "w") as f:
        json.dump(results, f, indent=4)
        
    # Generate Markdown Report Content
    md_content = f"""# Cybersecurity Local Audit Report
**Date/Time:** {results['timestamp']}  
**Auditor OS:** {results['os']}  
**Administrative Shell Access:** {results['runs_as_admin']}

---

## 1. Automated System Security Audit

### Firewall Status: **{results['firewall']['status']}**
* Detail: Profiles audited:
{chr(10).join([f"  * **{p}**: {status}" for p, status in results['firewall'].get('profiles', {}).items()])}

### Antivirus Status: **{results['antivirus']['status']}**
* Antivirus Active: **{results['antivirus'].get('antivirus_enabled', 'N/A')}**
* Real-time Scanning Enabled: **{results['antivirus'].get('realtime_protection_enabled', 'N/A')}**

### Disk Encryption Status: **{results['disk_encryption']['status']}**
* C: Volume Protection Status: **{results['disk_encryption'].get('protection_status', 'N/A')}**
* Status Details: {results['disk_encryption'].get('volume_status', 'N/A')}

### Screen Lock Status: **{results['lock_timeout']['status']}**
* Screen Saver Timeout: **{results['lock_timeout'].get('timeout_seconds', 'N/A')} seconds** (Target: <= 300 seconds)
* Require Password on Wake: **{results['lock_timeout'].get('password_required_on_wake', 'N/A')}**

---

## 2. Manual Checklist Results

{chr(10).join([f"* **{k.replace('_', ' ').title()}**: {v}" for k, v in results['manual_checklist'].items()])}

---

## 3. Remediation & Action Items

"""
    # Generate custom action items dynamically based on failed audits
    action_items = []
    if results['firewall']['status'] == "FAIL":
        action_items.append("* [ ] **Enable Windows Firewall** for Domain, Private, and Public network profiles.")
    if results['antivirus']['status'] == "FAIL":
        action_items.append("* [ ] **Turn on Windows Defender** and ensure Real-time protection is enabled.")
    if results['disk_encryption']['status'] == "FAIL":
        action_items.append("* [ ] **Turn on BitLocker drive encryption** for the local system drive (C:).")
    if results['lock_timeout']['status'] == "FAIL":
        action_items.append("* [ ] **Configure Screen Saver Timeout** to 5 minutes or less, and enable 'On resume, display logon screen'.")
        
    for key, val in results['manual_checklist'].items():
        if val == "NO":
            action_items.append(f"* [ ] **Address manual gap**: Remediation needed for **{key.replace('_', ' ').title()}**.")
            
    if not action_items:
        md_content += "🎉 **Excellent work! All automated audits and manual checkboxes passed security baselines.**\n"
    else:
        md_content += "The following remediation items must be addressed to comply with the Cybersecurity Policy:\n\n"
        md_content += "\n".join(action_items) + "\n"
        
    with open(md_filename, "w", encoding="utf-8") as f:
        f.write(md_content)
        
    print(f"\n{Colors.BOLD}Reports generated successfully:{Colors.END}")
    print(f" - JSON format: [security_audit_{timestamp}.json](file:///{os.path.abspath(json_filename).replace(os.sep, '/')})")
    print(f" - Markdown format: [security_audit_{timestamp}.md](file:///{os.path.abspath(md_filename).replace(os.sep, '/')})")
    
    return json_filename, md_filename

# ==============================================================================
# GUI Implementation (Aegis SIEM Dark Theme Style)
# ==============================================================================

GUI_BG = "#0B0F19"
GUI_CARD_BG = "#151B2C"
GUI_CARD_BORDER = "#1E293B"
GUI_TEXT_PRIMARY = "#F3F4F6"
GUI_TEXT_SECONDARY = "#9CA3AF"

REMEDIATIONS = {
    "firewall": "Enable Windows Defender Firewall for Domain, Private, and Public profiles.",
    "antivirus": "Turn on Windows Defender and enable Real-time scanning in Windows Security.",
    "disk_encryption": "Enable BitLocker drive encryption for the local system drive (C:).",
    "lock_timeout": "Configure Screen Saver Timeout to 5 minutes or less, and enable 'On resume, display logon screen'."
}

MANUAL_QUESTIONS = [
    ("Are passwords kept off sticky notes/plain sight?", "password_hygiene"),
    ("Are confidential papers in locked drawers?", "physical_data_protection"),
    ("Is Guest Wi-Fi strictly isolated from corporate?", "network_isolation"),
    ("Are backups stored offline/immutably?", "backup_integrity"),
    ("Is offboarding access revocation immediate?", "offboarding_governance")
]

class ToggleSwitch(tk.Canvas):
    def __init__(self, parent, command=None, width=50, height=26, bg='#151B2C', active_bg='#10B981', inactive_bg='#475569', handle_color='#FFFFFF', **kwargs):
        super().__init__(parent, width=width, height=height, bg=bg, highlightthickness=0, bd=0, **kwargs)
        self.command = command
        self.active_bg = active_bg
        self.inactive_bg = inactive_bg
        self.handle_color = handle_color
        self.state = False
        self.width = width
        self.height = height
        self.draw()
        self.bind("<Button-1>", self.toggle)
        
    def draw(self):
        self.delete("all")
        r = self.height / 2
        bg = self.active_bg if self.state else self.inactive_bg
        # Background capsule
        self.create_oval(0, 0, r*2, self.height, fill=bg, outline=bg)
        self.create_oval(self.width - r*2, 0, self.width, self.height, fill=bg, outline=bg)
        self.create_rectangle(r, 0, self.width - r, self.height, fill=bg, outline=bg)
        # Handle circle
        offset = self.width - r*2 if self.state else 0
        self.create_oval(offset + 2, 2, offset + r*2 - 2, self.height - 2, fill=self.handle_color, outline=self.handle_color)

    def toggle(self, event=None):
        self.state = not self.state
        self.draw()
        if self.command:
            self.command(self.state)
            
    def get(self):
        return self.state

    def set(self, val):
        self.state = bool(val)
        self.draw()

class HoverButton(tk.Button):
    def __init__(self, parent, bg_color, hover_color, fg_color="#FFFFFF", *args, **kwargs):
        super().__init__(parent, bg=bg_color, fg=fg_color, activebackground=hover_color, activeforeground=fg_color, relief="flat", bd=0, highlightthickness=0, *args, **kwargs)
        self.bg_color = bg_color
        self.hover_color = hover_color
        self.config(disabledforeground="#6B7280")
        self.bind("<Enter>", self.on_enter)
        self.bind("<Leave>", self.on_leave)
        
    def on_enter(self, e):
        if self['state'] != 'disabled':
            self.config(bg=self.hover_color)
            
    def on_leave(self, e):
        if self['state'] != 'disabled':
            self.config(bg=self.bg_color)

class StatusCard(tk.Frame):
    def __init__(self, parent, title, *args, **kwargs):
        super().__init__(parent, bg=GUI_CARD_BORDER, bd=0, highlightthickness=0, *args, **kwargs)
        self.inner = tk.Frame(self, bg=GUI_CARD_BG)
        self.inner.pack(padx=1, pady=1, fill="both", expand=True)
        
        # Left status indicator bar
        self.indicator = tk.Frame(self.inner, width=6, bg="#6B7280")
        self.indicator.pack(side="left", fill="y")
        
        # Content container
        self.content = tk.Frame(self.inner, bg=GUI_CARD_BG, padx=12, pady=10)
        self.content.pack(side="left", fill="both", expand=True)
        
        # Title
        self.title_label = tk.Label(self.content, text=title, font=("Segoe UI", 11, "bold"), fg=GUI_TEXT_PRIMARY, bg=GUI_CARD_BG, anchor="w")
        self.title_label.pack(fill="x")
        
        # Status Badge Row
        self.status_frame = tk.Frame(self.content, bg=GUI_CARD_BG)
        self.status_frame.pack(fill="x", pady=2)
        
        self.status_badge = tk.Label(self.status_frame, text="PENDING", font=("Segoe UI", 8, "bold"), fg="#FFFFFF", bg="#374151", padx=6, pady=2)
        self.status_badge.pack(side="left")
        
        self.details_label = tk.Label(self.content, text="Audit has not been run yet.", font=("Segoe UI", 9), fg=GUI_TEXT_SECONDARY, bg=GUI_CARD_BG, anchor="w", justify="left", wraplength=400)
        self.details_label.pack(fill="x", pady=(4, 0))
        
        # Remediation frame (hidden initially)
        self.remedy_frame = tk.Frame(self.content, bg=GUI_CARD_BG)
        self.remedy_label = tk.Label(self.remedy_frame, text="", font=("Segoe UI", 9, "italic"), fg="#F59E0B", bg=GUI_CARD_BG, anchor="w", justify="left", wraplength=400)
        self.remedy_label.pack(fill="x", pady=(4, 0))
        
    def update_status(self, status, details, remedy=None):
        if status == "PASS":
            color = "#10B981"
            bg_badge = "#065F46"
            fg_badge = "#A7F3D0"
        elif status == "FAIL":
            color = "#EF4444"
            bg_badge = "#991B1B"
            fg_badge = "#FEE2E2"
        elif status == "WARNING" or status == "WARN":
            color = "#F59E0B"
            bg_badge = "#92400E"
            fg_badge = "#FEF3C7"
        else:
            color = "#6B7280"
            bg_badge = "#374151"
            fg_badge = "#E5E7EB"
            
        self.indicator.config(bg=color)
        self.status_badge.config(text=status, bg=bg_badge, fg=fg_badge)
        self.details_label.config(text=details)
        
        if remedy and status != "PASS":
            self.remedy_label.config(text=f"Remediation: {remedy}")
            self.remedy_frame.pack(fill="x")
        else:
            self.remedy_frame.pack_forget()

class ChecklistRow(tk.Frame):
    def __init__(self, parent, text, key, *args, **kwargs):
        super().__init__(parent, bg=GUI_CARD_BG, pady=8, *args, **kwargs)
        self.key = key
        
        self.label = tk.Label(self, text=text, font=("Segoe UI", 10), fg=GUI_TEXT_PRIMARY, bg=GUI_CARD_BG, anchor="w", justify="left", wraplength=300)
        self.label.pack(side="left", fill="x", expand=True)
        
        self.switch = ToggleSwitch(self)
        self.switch.pack(side="right", padx=10)
        
    def get_value(self):
        return "YES" if self.switch.get() else "NO"

# --- USERS LIST MODAL ---
class UsersListWindow(tk.Toplevel):
    def __init__(self, parent):
        super().__init__(parent, bg=GUI_BG)
        self.title("Aegis System Accounts")
        self.geometry("480x460")
        self.resizable(False, False)
        self.transient(parent)
        self.grab_set()
        
        # Center popup
        parent.update_idletasks()
        x = parent.winfo_x() + (parent.winfo_width() - 480) // 2
        y = parent.winfo_y() + (parent.winfo_height() - 460) // 2
        self.geometry(f"+{x}+{y}")
        
        # Header
        header = tk.Frame(self, bg="#111827", pady=15, padx=20)
        header.pack(fill="x")
        
        title = tk.Label(header, text="SYSTEM USER ACCOUNTS", font=("Segoe UI", 12, "bold"), fg=GUI_TEXT_PRIMARY, bg="#111827")
        title.pack(anchor="w")
        
        self.summary_label = tk.Label(header, text="Retrieving local account details...", font=("Segoe UI", 9), fg=GUI_TEXT_SECONDARY, bg="#111827")
        self.summary_label.pack(anchor="w")
        
        # List Area
        self.list_container = tk.Frame(self, bg=GUI_BG, padx=15, pady=15)
        self.list_container.pack(fill="both", expand=True)
        
        self.canvas = tk.Canvas(self.list_container, bg=GUI_BG, highlightthickness=0)
        self.scrollbar = ttk.Scrollbar(self.list_container, orient="vertical", command=self.canvas.yview)
        self.scrollable_frame = tk.Frame(self.canvas, bg=GUI_BG)
        
        self.scrollable_frame.bind(
            "<Configure>",
            lambda e: self.canvas.configure(scrollregion=self.canvas.bbox("all"))
        )
        
        self.canvas.create_window((0, 0), window=self.scrollable_frame, anchor="nw", width=420)
        self.canvas.configure(yscrollcommand=self.scrollbar.set)
        
        self.canvas.pack(side="left", fill="both", expand=True)
        self.scrollbar.pack(side="right", fill="y")
        
        # Mousewheel
        self.canvas.bind("<Enter>", lambda e: self.canvas.bind_all("<MouseWheel>", self.on_mousewheel))
        self.canvas.bind("<Leave>", lambda e: self.canvas.unbind_all("<MouseWheel>"))
        
        self.loading_lbl = tk.Label(self.scrollable_frame, text="Querying Windows Local Accounts...", font=("Segoe UI", 10), fg=GUI_TEXT_SECONDARY, bg=GUI_BG)
        self.loading_lbl.pack(pady=40)
        
        threading.Thread(target=self.fetch_users, daemon=True).start()
        
    def on_mousewheel(self, event):
        self.canvas.yview_scroll(int(-1*(event.delta/120)), "units")
        
    def fetch_users(self):
        cmd = "$admins = Get-LocalGroupMember -Group 'Administrators' -ErrorAction SilentlyContinue | ForEach-Object { $_.Name.Split('\\')[-1] }; Get-LocalUser | ForEach-Object { $name = $_.Name; [PSCustomObject]@{ Name=$name; Enabled=$_.Enabled; IsAdmin=($admins -contains $name) } } | ConvertTo-Json"
        output = run_ps_cmd(cmd)
        
        users = []
        if output:
            try:
                users = json.loads(output)
                if isinstance(users, dict):
                    users = [users]
            except Exception:
                pass
                
        if not users:
            try:
                result = subprocess.run(["net", "user"], capture_output=True, text=True)
                lines = result.stdout.split('\n')
                start_parsing = False
                usernames = []
                for line in lines:
                    if "----------------------------------------" in line:
                        start_parsing = True
                        continue
                    if start_parsing:
                        if "The command completed successfully." in line:
                            break
                        parts = [p.strip() for p in line.split() if p.strip()]
                        usernames.extend(parts)
                
                member_check = subprocess.run(["net", "localgroup", "Administrators"], capture_output=True, text=True)
                admin_output = member_check.stdout
                
                for u in usernames:
                    if not u:
                        continue
                    is_admin_user = u.lower() in admin_output.lower() or u == "Administrator"
                    users.append({"Name": u, "Enabled": True, "IsAdmin": is_admin_user})
            except Exception:
                pass
                
        self.after(0, lambda: self.display_users(users))
        
    def display_users(self, users):
        self.loading_lbl.destroy()
        
        if not users:
            no_users = tk.Label(self.scrollable_frame, text="No users found or query failed.", font=("Segoe UI", 10), fg=GUI_TEXT_SECONDARY, bg=GUI_BG)
            no_users.pack(pady=20)
            self.summary_label.config(text="Query failed.")
            return
            
        total_users = len(users)
        admins_count = sum(1 for u in users if u.get("IsAdmin"))
        limited_count = total_users - admins_count
        
        self.summary_label.config(text=f"Total: {total_users}  |  Administrators: {admins_count}  |  Standard Users: {limited_count}")
        
        for u in users:
            name = u.get("Name", "Unknown")
            enabled = u.get("Enabled", True)
            is_admin_user = u.get("IsAdmin", False)
            
            card = tk.Frame(self.scrollable_frame, bg=GUI_CARD_BG, bd=1, highlightbackground=GUI_CARD_BORDER, highlightcolor=GUI_CARD_BORDER, highlightthickness=1)
            card.pack(fill="x", pady=4, ipady=4)
            
            name_label = tk.Label(card, text=name, font=("Segoe UI", 10, "bold"), fg=GUI_TEXT_PRIMARY, bg=GUI_CARD_BG, anchor="w")
            name_label.pack(side="left", padx=12, fill="x", expand=True)
            
            badges_frame = tk.Frame(card, bg=GUI_CARD_BG)
            badges_frame.pack(side="right", padx=12)
            
            if is_admin_user:
                role_text = "ADMIN"
                role_bg = "#991B1B"
                role_fg = "#FEE2E2"
            else:
                role_text = "STANDARD"
                role_bg = "#1E3A8A"
                role_fg = "#DBEAFE"
                
            role_badge = tk.Label(badges_frame, text=role_text, font=("Segoe UI", 7, "bold"), fg=role_fg, bg=role_bg, padx=6, pady=2)
            role_badge.pack(side="left", padx=4)
            
            if enabled:
                status_text = "ACTIVE"
                status_bg = "#065F46"
                status_fg = "#A7F3D0"
            else:
                status_text = "DISABLED"
                status_bg = "#374151"
                status_fg = "#E5E7EB"
                
            status_badge = tk.Label(badges_frame, text=status_text, font=("Segoe UI", 7, "bold"), fg=status_fg, bg=status_bg, padx=6, pady=2)
            status_badge.pack(side="left", padx=4)

class SecurityAuditorGUI:
    def __init__(self, root):
        self.root = root
        self.root.title("Aegis Local Security Auditor")
        self.root.geometry("980x680")
        self.root.configure(bg=GUI_BG)
        self.root.resizable(True, True)
        self.root.minsize(920, 640)
        
        self.scan_results = None
        self.is_scanning = False
        
        self.setup_styles()
        self.create_widgets()
        self.check_admin_status()
        
    def setup_styles(self):
        style = ttk.Style()
        style.theme_use('clam')
        style.configure("TProgressbar", thickness=6, troughcolor=GUI_CARD_BG, background="#3B82F6", borderwidth=0)
        style.configure("TFrame", background=GUI_BG)
        
    def check_admin_status(self):
        if not is_admin():
            self.admin_banner = tk.Frame(self.root, bg="#92400E", pady=6)
            self.admin_banner.pack(side="top", fill="x")
            
            warn_lbl = tk.Label(self.admin_banner, 
                                text="⚠ Warning: Running without Administrator privileges. BitLocker check and other details may fail.", 
                                font=("Segoe UI", 9, "bold"), fg="#FEF3C7", bg="#92400E")
            warn_lbl.pack()
            
            self.admin_badge_bg = "#92400E"
            self.admin_badge_hover_bg = "#B45309"
            self.admin_badge.config(text="LIMITED USER (Click to view list)", bg=self.admin_badge_bg, fg="#FEF3C7")
        else:
            self.admin_badge_bg = "#065F46"
            self.admin_badge_hover_bg = "#047857"
            self.admin_badge.config(text="ADMIN ACCESS (Click to view list)", bg=self.admin_badge_bg, fg="#A7F3D0")
            
        self.admin_badge.bind("<Enter>", lambda e: self.admin_badge.config(bg=self.admin_badge_hover_bg))
        self.admin_badge.bind("<Leave>", lambda e: self.admin_badge.config(bg=self.admin_badge_bg))
            
    def create_widgets(self):
        # 1. Header Frame
        header = tk.Frame(self.root, bg="#111827", pady=15, padx=20)
        header.pack(fill="x", side="top")
        
        title_frame = tk.Frame(header, bg="#111827")
        title_frame.pack(side="left")
        
        title = tk.Label(title_frame, text="AEGIS LOCAL SECURITY AUDITOR", font=("Segoe UI", 15, "bold"), fg=GUI_TEXT_PRIMARY, bg="#111827")
        title.pack(anchor="w")
        
        subtitle = tk.Label(title_frame, text="Compliance & Endpoint Integrity Engine", font=("Segoe UI", 9), fg=GUI_TEXT_SECONDARY, bg="#111827")
        subtitle.pack(anchor="w")
        
        # Interactive Clickable Privilege Badge
        self.admin_badge = tk.Label(header, text="CHECKING PRIVILEGES...", font=("Segoe UI", 9, "bold"), fg="#FFFFFF", bg="#374151", padx=8, pady=4, cursor="hand2")
        self.admin_badge.pack(side="right", padx=(10, 0))
        self.admin_badge.bind("<Button-1>", lambda e: self.show_users_list())
        
        self.overall_status = tk.Label(header, text="READY TO SCAN (Click to Scan)", font=("Segoe UI", 10, "bold"), fg="#3B82F6", bg="#111827", padx=10, cursor="hand2")
        self.overall_status.pack(side="right")
        self.overall_status.bind("<Button-1>", lambda e: self.run_scan_from_status())
        self.overall_status.bind("<Enter>", lambda e: self.on_status_hover_enter())
        self.overall_status.bind("<Leave>", lambda e: self.on_status_hover_leave())
        
        # Line break
        sep = tk.Frame(self.root, height=1, bg="#1F2937")
        sep.pack(fill="x", side="top")
        
        # Main Layout container
        main_container = tk.Frame(self.root, bg=GUI_BG, padx=20, pady=20)
        main_container.pack(fill="both", expand=True)
        
        main_container.columnconfigure(0, weight=6, uniform="group")
        main_container.columnconfigure(1, weight=5, uniform="group")
        main_container.rowconfigure(0, weight=1)
        
        # --- LEFT PANEL (AUTOMATED AUDITS) ---
        left_panel = tk.Frame(main_container, bg=GUI_BG)
        left_panel.grid(row=0, column=0, sticky="nsew", padx=(0, 10))
        
        left_title = tk.Label(left_panel, text="AUTOMATED CONTROLS", font=("Segoe UI", 10, "bold"), fg=GUI_TEXT_SECONDARY, bg=GUI_BG, anchor="w")
        left_title.pack(fill="x", pady=(0, 8))
        
        cards_container = tk.Frame(left_panel, bg=GUI_BG)
        cards_container.pack(fill="both", expand=True)
        
        self.cards = {}
        self.cards["firewall"] = StatusCard(cards_container, "Windows Defender Firewall")
        self.cards["firewall"].pack(fill="x", pady=5)
        
        self.cards["antivirus"] = StatusCard(cards_container, "Antivirus & Real-time Scanning")
        self.cards["antivirus"].pack(fill="x", pady=5)
        
        self.cards["disk_encryption"] = StatusCard(cards_container, "Drive Encryption (BitLocker)")
        self.cards["disk_encryption"].pack(fill="x", pady=5)
        
        self.cards["lock_timeout"] = StatusCard(cards_container, "Screen Lock Timeout & Password Req.")
        self.cards["lock_timeout"].pack(fill="x", pady=5)
        
        # Progress Bar & Status (bottom of left column)
        self.progress_frame = tk.Frame(left_panel, bg=GUI_BG, pady=5)
        self.progress_frame.pack(fill="x", side="bottom")
        
        self.progress_label = tk.Label(self.progress_frame, text="", font=("Segoe UI", 9), fg=GUI_TEXT_SECONDARY, bg=GUI_BG, anchor="w")
        self.progress_label.pack(fill="x", pady=(0, 4))
        
        self.progress = ttk.Progressbar(self.progress_frame, style="TProgressbar")
        
        # --- RIGHT PANEL (MANUAL CHECKLIST & ACTIONS) ---
        right_panel = tk.Frame(main_container, bg=GUI_BG)
        right_panel.grid(row=0, column=1, sticky="nsew", padx=(10, 0))
        
        right_title = tk.Label(right_panel, text="PHYSICAL & GOVERNANCE CHECKS", font=("Segoe UI", 10, "bold"), fg=GUI_TEXT_SECONDARY, bg=GUI_BG, anchor="w")
        right_title.pack(fill="x", pady=(0, 8))
        
        checklist_card = tk.Frame(right_panel, bg=GUI_CARD_BG, bd=1, highlightbackground=GUI_CARD_BORDER, highlightcolor=GUI_CARD_BORDER, highlightthickness=1)
        checklist_card.pack(fill="x", ipady=4)
        
        self.switches = {}
        for idx, (question, key) in enumerate(MANUAL_QUESTIONS):
            row = ChecklistRow(checklist_card, question, key)
            row.pack(fill="x", padx=15, pady=2)
            self.switches[key] = row
            if idx < len(MANUAL_QUESTIONS) - 1:
                div = tk.Frame(checklist_card, height=1, bg=GUI_CARD_BORDER)
                div.pack(fill="x", padx=15)
                
        # Action Area
        action_card = tk.Frame(right_panel, bg=GUI_BG, pady=15)
        action_card.pack(fill="both", expand=True)
        
        self.run_btn = HoverButton(action_card, bg_color="#2563EB", hover_color="#1D4ED8", text="Run Security Scan", font=("Segoe UI", 11, "bold"), height=2, command=self.run_scan_thread)
        self.run_btn.pack(fill="x", pady=6)
        
        self.save_btn = HoverButton(action_card, bg_color="#059669", hover_color="#047857", text="Save Audit Reports", font=("Segoe UI", 11, "bold"), height=2, command=self.save_reports_gui)
        self.save_btn.pack(fill="x", pady=6)
        self.save_btn.config(state="disabled", bg="#1F2937")
        
        # Reports Saved Success Panel
        self.success_frame = tk.Frame(action_card, bg=GUI_CARD_BG, bd=1, highlightbackground=GUI_CARD_BORDER, highlightcolor=GUI_CARD_BORDER, highlightthickness=1, pady=12, padx=12)
        
        self.success_label = tk.Label(self.success_frame, text="", font=("Segoe UI", 9), fg="#10B981", bg=GUI_CARD_BG, justify="center")
        self.success_label.pack(fill="x", pady=(0, 8))
        
        sub_btn_frame = tk.Frame(self.success_frame, bg=GUI_CARD_BG)
        sub_btn_frame.pack(fill="x")
        
        self.open_md_btn = HoverButton(sub_btn_frame, bg_color="#374151", hover_color="#4B5563", text="Open Report (MD)", font=("Segoe UI", 9, "bold"), padx=10, pady=5, command=self.open_md_report)
        self.open_md_btn.pack(side="left", expand=True, fill="x", padx=4)
        
        self.open_dir_btn = HoverButton(sub_btn_frame, bg_color="#374151", hover_color="#4B5563", text="Open Folder", font=("Segoe UI", 9, "bold"), padx=10, pady=5, command=self.open_reports_dir)
        self.open_dir_btn.pack(side="right", expand=True, fill="x", padx=4)

    def show_users_list(self):
        UsersListWindow(self.root)

    def run_scan_thread(self):
        if self.is_scanning:
            return
            
        self.is_scanning = True
        self.overall_status.config(text="SCANNING...", fg="#F59E0B")
        self.run_btn.config(state="disabled", bg="#1F2937", text="Scanning...")
        self.save_btn.config(state="disabled", bg="#1F2937")
        self.success_frame.pack_forget()
        
        self.progress.pack(fill="x", pady=2)
        self.progress.config(mode="determinate", value=5)
        self.progress_label.config(text="Querying system security configurations...")
        
        # Reset all cards status
        for key, card in self.cards.items():
            card.update_status("PENDING", "Waiting for audit scheduler...")
            
        def worker():
            # Step 1: Firewall
            self.root.after(0, lambda: self.progress_label.config(text="Checking Windows Firewall status..."))
            fw = audit_firewall()
            self.root.after(0, lambda: self.update_scan_progress("firewall", fw, 30))
            
            # Step 2: Antivirus
            self.root.after(0, lambda: self.progress_label.config(text="Querying Antivirus & Defender config..."))
            av = audit_antivirus()
            self.root.after(0, lambda: self.update_scan_progress("antivirus", av, 55))
            
            # Step 3: Disk Encryption
            self.root.after(0, lambda: self.progress_label.config(text="Checking BitLocker volume encryption status..."))
            de = audit_disk_encryption()
            self.root.after(0, lambda: self.update_scan_progress("disk_encryption", de, 80))
            
            # Step 4: Screen Lock
            self.root.after(0, lambda: self.progress_label.config(text="Auditing local Screen Lock & timeout registry keys..."))
            lt = audit_lock_timeout()
            self.root.after(0, lambda: self.update_scan_progress("lock_timeout", lt, 100))
            
            # End
            self.root.after(0, lambda: self.finalize_scan(fw, av, de, lt))
            
        threading.Thread(target=worker, daemon=True).start()
        
    def update_scan_progress(self, key, result, progress_val):
        self.progress.config(value=progress_val)
        status = result.get("status", "FAIL")
        remedy = REMEDIATIONS.get(key, "")
        
        details = ""
        if key == "firewall":
            profiles = result.get("profiles", {})
            p_details = ", ".join([f"{p}: {s}" for p, s in profiles.items()])
            details = f"Active Profiles: {p_details}" if p_details else "Failed to retrieve active firewall profiles."
        elif key == "antivirus":
            av_enabled = result.get("antivirus_enabled", False)
            rt_enabled = result.get("realtime_protection_enabled", False)
            details = f"Antivirus: {'Active' if av_enabled else 'Disabled'}  |  Real-time Scanning: {'Active' if rt_enabled else 'Disabled'}"
        elif key == "disk_encryption":
            vol_status = result.get("volume_status", "Unknown")
            prot_status = result.get("protection_status", "Off")
            details = f"Volume C: Encryption is {prot_status} ({vol_status})"
        elif key == "lock_timeout":
            timeout = result.get("timeout_seconds", None)
            pwd_req = result.get("password_required_on_wake", False)
            timeout_str = f"{timeout // 60}m {timeout % 60}s" if timeout is not None else "Not set"
            details = f"Timeout Limit: {timeout_str}  |  Require Password on Wake: {'Yes' if pwd_req else 'No'}"
            
        self.cards[key].update_status(status, details, remedy)
        
    def finalize_scan(self, fw, av, de, lt):
        self.scan_results = {
            "timestamp": datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "os": f"{platform.system()} {platform.release()} (v{platform.version()})",
            "runs_as_admin": is_admin(),
            "firewall": fw,
            "antivirus": av,
            "disk_encryption": de,
            "lock_timeout": lt,
            "manual_checklist": {}
        }
        self.is_scanning = False
        self.run_btn.config(state="normal", bg="#2563EB", text="Re-Run Security Scan")
        self.save_btn.config(state="normal", bg="#059669")
        self.progress_label.config(text="Scan completed.")
        self.progress.pack_forget()
        
        all_passed = all(r.get("status") == "PASS" for r in [fw, av, de, lt])
        if all_passed:
            self.overall_status.config(text="ALL AUTOMATED CHECKS PASSED (Click to Scan)", fg="#10B981")
        else:
            self.overall_status.config(text="REMEDIATION REQUIRED (Click to Scan)", fg="#EF4444")
            
    def run_scan_from_status(self):
        if not self.is_scanning:
            self.run_scan_thread()
            
    def on_status_hover_enter(self):
        if not self.is_scanning:
            current_fg = self.overall_status['fg']
            self.original_status_fg = current_fg
            if current_fg == "#3B82F6": # Blue (Ready)
                hover_fg = "#60A5FA"
            elif current_fg == "#10B981": # Green (Pass)
                hover_fg = "#34D399"
            elif current_fg == "#EF4444": # Red (Remediation)
                hover_fg = "#F87171"
            else:
                hover_fg = "#9CA3AF"
            self.overall_status.config(fg=hover_fg)
            
    def on_status_hover_leave(self):
        if not self.is_scanning and hasattr(self, 'original_status_fg'):
            self.overall_status.config(fg=self.original_status_fg)
            
    def save_reports_gui(self):
        if not self.scan_results:
            messagebox.showerror("Error", "Please run the security scan first.")
            return
            
        manual_results = {
            "password_hygiene": self.switches["password_hygiene"].get_value(),
            "physical_data_protection": self.switches["physical_data_protection"].get_value(),
            "network_isolation": self.switches["network_isolation"].get_value(),
            "backup_integrity": self.switches["backup_integrity"].get_value(),
            "offboarding_governance": self.switches["offboarding_governance"].get_value()
        }
        self.scan_results["manual_checklist"] = manual_results
        
        try:
            json_file, md_file = save_reports(self.scan_results)
            self.json_report_path = os.path.abspath(json_file)
            self.md_report_path = os.path.abspath(md_file)
            
            self.success_frame.pack(fill="x", pady=10)
            self.success_label.config(text=f"Reports generated successfully!\n📄 {os.path.basename(md_file)}\n⚙ {os.path.basename(json_file)}")
            
            messagebox.showinfo("Reports Saved", f"Audit reports have been generated and saved:\n\n- {os.path.basename(md_file)}\n- {os.path.basename(json_file)}")
        except Exception as e:
            messagebox.showerror("Error", f"Failed to generate reports: {e}")
            
    def open_md_report(self):
        if hasattr(self, 'md_report_path') and os.path.exists(self.md_report_path):
            try:
                os.startfile(self.md_report_path)
            except Exception as e:
                messagebox.showerror("Error", f"Could not open Markdown file: {e}")
                
    def open_reports_dir(self):
        try:
            os.startfile(os.getcwd())
        except Exception as e:
            messagebox.showerror("Error", f"Could not open directory: {e}")

def run_gui():
    if not tkinter_available:
        raise ImportError("Tkinter graphical package is not installed/configured.")
    root = tk.Tk()
    app = SecurityAuditorGUI(root)
    root.mainloop()

# ==============================================================================
# CLI Entry Mode
# ==============================================================================

def run_cli():
    print(f"{Colors.BOLD}{Colors.BLUE}==============================================={Colors.END}")
    print(f"{Colors.BOLD}{Colors.BLUE}    SMALL BUSINESS LOCAL SECURITY AUDITOR      {Colors.END}")
    print(f"{Colors.BOLD}{Colors.BLUE}==============================================={Colors.END}")
    
    admin_state = is_admin()
    if not admin_state:
        print(f"\n{Colors.YELLOW}WARNING: Running without Administrator privileges.{Colors.END}")
        print("Certain audits (like BitLocker encryption queries) will fail or be unavailable.")
        print("Please close and restart this console as Administrator for a full audit.\n")
        
    results = {
        "timestamp": datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "os": f"{platform.system()} {platform.release()} (v{platform.version()})",
        "runs_as_admin": admin_state,
        "firewall": {},
        "antivirus": {},
        "disk_encryption": {},
        "lock_timeout": {},
        "manual_checklist": {}
    }
    
    results["firewall"] = audit_firewall()
    results["antivirus"] = audit_antivirus()
    results["disk_encryption"] = audit_disk_encryption()
    results["lock_timeout"] = audit_lock_timeout()
    
    results["manual_checklist"] = run_manual_checklist()
    
    save_reports(results)
    print(f"\n{Colors.BOLD}{Colors.GREEN}Audit finished.{Colors.END}")

def main():
    if platform.system() != "Windows":
        print(f"{Colors.RED}Error: This script is only designed for Windows systems.{Colors.END}")
        sys.exit(1)
        
    parser = argparse.ArgumentParser(description="Aegis Local Security Auditor")
    parser.add_argument("--cli", action="store_true", help="Force command-line interface execution")
    args, _ = parser.parse_known_args()
    
    if args.cli:
        run_cli()
    else:
        if tkinter_available:
            try:
                run_gui()
            except Exception as e:
                print(f"Failed to load graphical interface: {e}")
                print("Falling back to CLI mode...")
                run_cli()
        else:
            print("Tkinter not found. Falling back to CLI mode...")
            run_cli()

if __name__ == "__main__":
    main()
