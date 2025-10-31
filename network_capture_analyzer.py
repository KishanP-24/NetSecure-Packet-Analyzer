"""
NetSecure Packet Analyzer - Python Desktop Application
B.Tech 7th Semester Cybersecurity Project
Requirements: pip install scapy tkinter pillow
"""

import tkinter as tk
from tkinter import ttk, messagebox, filedialog
import threading
import json
from datetime import datetime
from scapy.all import sniff, IP, TCP, UDP, ICMP, ARP, DNS, Raw
from collections import defaultdict
import time

class PacketAnalyzer:
    def __init__(self, root):
        self.root = root
        self.root.title("NetSecure Packet Analyzer")
        self.root.geometry("1400x800")
        self.root.configure(bg="#1e293b")
        
        # Data storage
        self.packets = []
        self.is_capturing = False
        self.capture_thread = None
        self.stats = {"total": 0, "suspicious": 0, "encrypted": 0}
        self.threats = []
        self.anomaly_score = 0
        self.filter_type = "all"
        
        # Suspicious patterns
        self.suspicious_ports = [23, 135, 139, 445, 1433, 3306, 3389, 5900]
        self.suspicious_patterns = ["port scan", "SQL injection", "XSS attempt", "DDoS"]
        
        self.create_ui()
        
    def create_ui(self):
        # Header Frame
        header_frame = tk.Frame(self.root, bg="#0f172a", height=80)
        header_frame.pack(fill=tk.X, padx=10, pady=10)
        header_frame.pack_propagate(False)
        
        title_label = tk.Label(header_frame, text="🛡️ NetSecure Packet Analyzer", 
                              font=("Arial", 24, "bold"), bg="#0f172a", fg="#60a5fa")
        title_label.pack(side=tk.LEFT, padx=20)
        
        subtitle_label = tk.Label(header_frame, text="Real-time Network Security Monitoring", 
                                 font=("Arial", 12), bg="#0f172a", fg="#93c5fd")
        subtitle_label.pack(side=tk.LEFT, padx=20)
        
        # Control Buttons
        self.start_btn = tk.Button(header_frame, text="▶ Start Capture", 
                                   command=self.toggle_capture,
                                   bg="#16a34a", fg="white", font=("Arial", 12, "bold"),
                                   padx=20, pady=10, cursor="hand2")
        self.start_btn.pack(side=tk.RIGHT, padx=5)
        
        export_btn = tk.Button(header_frame, text="💾 Export", 
                              command=self.export_data,
                              bg="#2563eb", fg="white", font=("Arial", 12, "bold"),
                              padx=20, pady=10, cursor="hand2")
        export_btn.pack(side=tk.RIGHT, padx=5)
        
        # Stats Frame
        stats_frame = tk.Frame(self.root, bg="#1e293b")
        stats_frame.pack(fill=tk.X, padx=10, pady=5)
        
        self.total_label = self.create_stat_card(stats_frame, "📊 Total Packets", "0", "#3b82f6")
        self.suspicious_label = self.create_stat_card(stats_frame, "⚠️ Suspicious", "0", "#ef4444")
        self.encrypted_label = self.create_stat_card(stats_frame, "🔒 Encrypted", "0", "#10b981")
        self.anomaly_label = self.create_stat_card(stats_frame, "⚡ Anomaly Score", "0%", "#f59e0b")
        
        # Threat Alert Frame
        self.threat_frame = tk.Frame(self.root, bg="#7f1d1d", height=100)
        self.threat_text = tk.Text(self.threat_frame, bg="#991b1b", fg="#fecaca",
                                   font=("Courier", 9), height=4, wrap=tk.WORD)
        self.threat_text.pack(fill=tk.BOTH, padx=5, pady=5)
        
        # Filter Frame
        filter_frame = tk.Frame(self.root, bg="#0f172a", height=60)
        filter_frame.pack(fill=tk.X, padx=10, pady=5)
        filter_frame.pack_propagate(False)
        
        tk.Label(filter_frame, text="🔍 Filter:", bg="#0f172a", fg="white",
                font=("Arial", 10, "bold")).pack(side=tk.LEFT, padx=10)
        
        self.search_var = tk.StringVar()
        search_entry = tk.Entry(filter_frame, textvariable=self.search_var, 
                               font=("Arial", 10), width=30)
        search_entry.pack(side=tk.LEFT, padx=5)
        search_entry.bind("<KeyRelease>", lambda e: self.update_packet_table())
        
        filters = ["All", "Suspicious", "Encrypted", "TCP", "UDP", "HTTP", "HTTPS"]
        for f in filters:
            color = "#ef4444" if f == "Suspicious" else "#10b981" if f == "Encrypted" else "#6366f1"
            btn = tk.Button(filter_frame, text=f, command=lambda x=f: self.set_filter(x),
                          bg=color, fg="white", font=("Arial", 9, "bold"), 
                          padx=15, pady=5, cursor="hand2")
            btn.pack(side=tk.LEFT, padx=3)
        
        # Packet Table Frame
        table_frame = tk.Frame(self.root, bg="#1e293b")
        table_frame.pack(fill=tk.BOTH, expand=True, padx=10, pady=5)
        
        # Scrollbars
        vsb = ttk.Scrollbar(table_frame, orient="vertical")
        vsb.pack(side=tk.RIGHT, fill=tk.Y)
        
        hsb = ttk.Scrollbar(table_frame, orient="horizontal")
        hsb.pack(side=tk.BOTTOM, fill=tk.X)
        
        # Treeview for packet table
        columns = ("Time", "Source IP", "Dest IP", "Protocol", "Size", "Status")
        self.tree = ttk.Treeview(table_frame, columns=columns, show="headings",
                                yscrollcommand=vsb.set, xscrollcommand=hsb.set)
        
        vsb.config(command=self.tree.yview)
        hsb.config(command=self.tree.xview)
        
        # Configure columns
        self.tree.heading("Time", text="Time")
        self.tree.heading("Source IP", text="Source IP")
        self.tree.heading("Dest IP", text="Dest IP")
        self.tree.heading("Protocol", text="Protocol")
        self.tree.heading("Size", text="Size (bytes)")
        self.tree.heading("Status", text="Status")
        
        self.tree.column("Time", width=100)
        self.tree.column("Source IP", width=200)
        self.tree.column("Dest IP", width=200)
        self.tree.column("Protocol", width=100)
        self.tree.column("Size", width=100)
        self.tree.column("Status", width=200)
        
        # Style for treeview
        style = ttk.Style()
        style.theme_use("clam")
        style.configure("Treeview", background="#334155", foreground="white",
                       fieldbackground="#334155", font=("Courier", 9))
        style.configure("Treeview.Heading", background="#0f172a", foreground="white",
                       font=("Arial", 10, "bold"))
        style.map("Treeview", background=[("selected", "#3b82f6")])
        
        self.tree.pack(fill=tk.BOTH, expand=True)
        self.tree.bind("<Double-1>", self.show_packet_details)
        
        # Status Bar
        self.status_bar = tk.Label(self.root, text="Ready to capture packets", 
                                   bg="#0f172a", fg="#60a5fa", font=("Arial", 9),
                                   anchor=tk.W)
        self.status_bar.pack(fill=tk.X, side=tk.BOTTOM)
        
    def create_stat_card(self, parent, title, value, color):
        card = tk.Frame(parent, bg="#0f172a", relief=tk.RAISED, bd=2)
        card.pack(side=tk.LEFT, fill=tk.BOTH, expand=True, padx=5)
        
        tk.Label(card, text=title, bg="#0f172a", fg="#94a3b8",
                font=("Arial", 10)).pack(pady=(10, 0))
        
        value_label = tk.Label(card, text=value, bg="#0f172a", fg=color,
                              font=("Arial", 24, "bold"))
        value_label.pack(pady=(0, 10))
        
        return value_label
    
    def set_filter(self, filter_type):
        self.filter_type = filter_type.lower()
        self.update_packet_table()
        self.status_bar.config(text=f"Filter applied: {filter_type}")
    
    def toggle_capture(self):
        if not self.is_capturing:
            self.start_capture()
        else:
            self.stop_capture()
    
    def start_capture(self):
        self.is_capturing = True
        self.start_btn.config(text="⏹ Stop Capture", bg="#dc2626")
        self.status_bar.config(text="🔴 Capturing packets...")
        
        self.capture_thread = threading.Thread(target=self.capture_packets, daemon=True)
        self.capture_thread.start()
    
    def stop_capture(self):
        self.is_capturing = False
        self.start_btn.config(text="▶ Start Capture", bg="#16a34a")
        self.status_bar.config(text="Capture stopped")
    
    def capture_packets(self):
        """Capture packets using Scapy"""
        def packet_handler(packet):
            if not self.is_capturing:
                return True  # Stop sniffing
            
            try:
                packet_data = self.parse_packet(packet)
                if packet_data:
                    self.packets.insert(0, packet_data)
                    if len(self.packets) > 1000:  # Limit to 1000 packets
                        self.packets = self.packets[:1000]
                    
                    # Update stats
                    self.stats["total"] += 1
                    if packet_data["suspicious"]:
                        self.stats["suspicious"] += 1
                        self.add_threat(packet_data)
                        self.anomaly_score = min(100, self.anomaly_score + 5)
                    else:
                        self.anomaly_score = max(0, self.anomaly_score - 0.5)
                    
                    if packet_data["encrypted"]:
                        self.stats["encrypted"] += 1
                    
                    # Update UI in main thread
                    self.root.after(0, self.update_ui)
            except Exception as e:
                print(f"Error processing packet: {e}")
        
        try:
            # Sniff packets (requires admin/root privileges)
            sniff(prn=packet_handler, store=0, stop_filter=lambda x: not self.is_capturing)
        except PermissionError:
            self.root.after(0, lambda: messagebox.showerror(
                "Permission Error", 
                "Please run this program as Administrator/Root to capture packets!"
            ))
            self.root.after(0, self.stop_capture)
        except Exception as e:
            self.root.after(0, lambda: messagebox.showerror(
                "Capture Error", 
                f"Error capturing packets: {str(e)}"
            ))
            self.root.after(0, self.stop_capture)
    
    def parse_packet(self, packet):
        """Parse packet information"""
        try:
            if not packet.haslayer(IP):
                return None
            
            ip_layer = packet[IP]
            protocol = "Unknown"
            src_port = dst_port = 0
            encrypted = False
            suspicious = False
            payload = "Normal data"
            
            # Determine protocol
            if packet.haslayer(TCP):
                protocol = "TCP"
                src_port = packet[TCP].sport
                dst_port = packet[TCP].dport
                
                # Check for HTTP/HTTPS
                if dst_port == 80 or src_port == 80:
                    protocol = "HTTP"
                elif dst_port == 443 or src_port == 443:
                    protocol = "HTTPS"
                    encrypted = True
                
                # Check for suspicious ports
                if dst_port in self.suspicious_ports or src_port in self.suspicious_ports:
                    suspicious = True
                    payload = "Suspicious port access"
                    
            elif packet.haslayer(UDP):
                protocol = "UDP"
                src_port = packet[UDP].sport
                dst_port = packet[UDP].dport
                
                if dst_port == 53 or src_port == 53:
                    protocol = "DNS"
                    
            elif packet.haslayer(ICMP):
                protocol = "ICMP"
                
            elif packet.haslayer(ARP):
                protocol = "ARP"
            
            # Check for potential port scan (high port numbers)
            if dst_port > 50000 or src_port > 50000:
                suspicious = True
                payload = "Potential port scan"
            
            # Check for encrypted protocols
            if protocol in ["HTTPS", "SSH", "TLS"]:
                encrypted = True
            
            packet_info = {
                "timestamp": datetime.now().strftime("%H:%M:%S"),
                "src_ip": ip_layer.src,
                "dst_ip": ip_layer.dst,
                "src_port": src_port,
                "dst_port": dst_port,
                "protocol": protocol,
                "size": len(packet),
                "ttl": ip_layer.ttl if hasattr(ip_layer, 'ttl') else 0,
                "suspicious": suspicious,
                "encrypted": encrypted,
                "payload": payload
            }
            
            return packet_info
            
        except Exception as e:
            print(f"Error parsing packet: {e}")
            return None
    
    def add_threat(self, packet):
        """Add threat to threat list"""
        threat = {
            "time": packet["timestamp"],
            "type": packet["payload"],
            "source": packet["src_ip"]
        }
        self.threats.insert(0, threat)
        if len(self.threats) > 5:
            self.threats = self.threats[:5]
    
    def update_ui(self):
        """Update UI with current stats"""
        self.total_label.config(text=str(self.stats["total"]))
        self.suspicious_label.config(text=str(self.stats["suspicious"]))
        self.encrypted_label.config(text=str(self.stats["encrypted"]))
        self.anomaly_label.config(text=f"{self.anomaly_score:.1f}%")
        
        # Update threat display
        if self.threats:
            self.threat_frame.pack(fill=tk.X, padx=10, pady=5, before=self.tree.master)
            self.threat_text.delete(1.0, tk.END)
            self.threat_text.insert(1.0, "⚠️ RECENT THREATS DETECTED:\n")
            for threat in self.threats:
                self.threat_text.insert(tk.END, 
                    f"[{threat['time']}] {threat['type']} from {threat['source']}\n")
        
        self.update_packet_table()
    
    def update_packet_table(self):
        """Update packet table with filtered packets"""
        # Clear current items
        for item in self.tree.get_children():
            self.tree.delete(item)
        
        search_term = self.search_var.get().lower()
        
        # Filter and display packets
        for packet in self.packets[:100]:  # Show only first 100
            # Apply filters
            if self.filter_type != "all":
                if self.filter_type == "suspicious" and not packet["suspicious"]:
                    continue
                if self.filter_type == "encrypted" and not packet["encrypted"]:
                    continue
                if self.filter_type not in ["suspicious", "encrypted"] and \
                   packet["protocol"].lower() != self.filter_type:
                    continue
            
            # Apply search
            if search_term and search_term not in packet["src_ip"].lower() and \
               search_term not in packet["dst_ip"].lower() and \
               search_term not in packet["protocol"].lower():
                continue
            
            # Prepare row data
            status = []
            if packet["suspicious"]:
                status.append("⚠️ Threat")
            if packet["encrypted"]:
                status.append("🔒 Encrypted")
            
            values = (
                packet["timestamp"],
                f"{packet['src_ip']}:{packet['src_port']}",
                f"{packet['dst_ip']}:{packet['dst_port']}",
                packet["protocol"],
                packet["size"],
                " ".join(status) if status else "Normal"
            )
            
            # Insert with tag for coloring
            tag = "suspicious" if packet["suspicious"] else "normal"
            self.tree.insert("", 0, values=values, tags=(tag,))
        
        # Configure tags for colors
        self.tree.tag_configure("suspicious", background="#7f1d1d")
        self.tree.tag_configure("normal", background="#334155")
    
    def show_packet_details(self, event):
        """Show detailed packet information"""
        selection = self.tree.selection()
        if not selection:
            return
        
        item = self.tree.item(selection[0])
        values = item["values"]
        
        # Find the packet in our list
        src_info = values[1].split(":")
        for packet in self.packets:
            if packet["src_ip"] == src_info[0] and str(packet["src_port"]) == src_info[1]:
                self.display_packet_details(packet)
                break
    
    def display_packet_details(self, packet):
        """Display packet details in a popup"""
        detail_window = tk.Toplevel(self.root)
        detail_window.title("Packet Details")
        detail_window.geometry("600x500")
        detail_window.configure(bg="#1e293b")
        
        # Header
        header = tk.Label(detail_window, text="📦 Packet Details", 
                         font=("Arial", 18, "bold"), bg="#0f172a", fg="#60a5fa")
        header.pack(fill=tk.X, pady=10)
        
        # Details frame
        details_frame = tk.Frame(detail_window, bg="#1e293b")
        details_frame.pack(fill=tk.BOTH, expand=True, padx=20, pady=10)
        
        details = [
            ("Timestamp:", packet["timestamp"]),
            ("Protocol:", packet["protocol"]),
            ("Source IP:", packet["src_ip"]),
            ("Source Port:", packet["src_port"]),
            ("Destination IP:", packet["dst_ip"]),
            ("Destination Port:", packet["dst_port"]),
            ("Packet Size:", f"{packet['size']} bytes"),
            ("TTL:", packet["ttl"]),
            ("Encrypted:", "✅ Yes" if packet["encrypted"] else "❌ No"),
            ("Suspicious:", "⚠️ Yes" if packet["suspicious"] else "✅ No")
        ]
        
        for i, (label, value) in enumerate(details):
            tk.Label(details_frame, text=label, font=("Arial", 11, "bold"),
                    bg="#1e293b", fg="#94a3b8", anchor=tk.W).grid(
                    row=i, column=0, sticky=tk.W, pady=5, padx=5)
            tk.Label(details_frame, text=str(value), font=("Courier", 11),
                    bg="#1e293b", fg="white", anchor=tk.W).grid(
                    row=i, column=1, sticky=tk.W, pady=5, padx=5)
        
        # Payload
        payload_label = tk.Label(details_frame, text="Payload Analysis:", 
                                font=("Arial", 11, "bold"),
                                bg="#1e293b", fg="#94a3b8", anchor=tk.W)
        payload_label.grid(row=len(details), column=0, columnspan=2, 
                          sticky=tk.W, pady=(20, 5), padx=5)
        
        payload_text = tk.Text(details_frame, height=4, font=("Courier", 10),
                              bg="#0f172a", fg="#10b981" if not packet["suspicious"] else "#ef4444")
        payload_text.grid(row=len(details)+1, column=0, columnspan=2, 
                         sticky=tk.EW, pady=5, padx=5)
        payload_text.insert(1.0, packet["payload"])
        payload_text.config(state=tk.DISABLED)
        
        # Security alert
        if packet["suspicious"]:
            alert_frame = tk.Frame(details_frame, bg="#7f1d1d", relief=tk.RAISED, bd=2)
            alert_frame.grid(row=len(details)+2, column=0, columnspan=2,
                           sticky=tk.EW, pady=10, padx=5)
            
            tk.Label(alert_frame, text="⚠️ SECURITY ALERT", 
                    font=("Arial", 12, "bold"), bg="#7f1d1d", fg="#fecaca").pack(pady=5)
            tk.Label(alert_frame, 
                    text="This packet has been flagged as potentially malicious.\n"
                         "Recommended: Block source IP and investigate further.",
                    font=("Arial", 10), bg="#7f1d1d", fg="#fca5a5", 
                    justify=tk.LEFT).pack(pady=5, padx=10)
        
        # Close button
        tk.Button(detail_window, text="Close", command=detail_window.destroy,
                 bg="#ef4444", fg="white", font=("Arial", 11, "bold"),
                 padx=30, pady=10, cursor="hand2").pack(pady=20)
    
    def export_data(self):
        """Export captured packets to JSON file"""
        if not self.packets:
            messagebox.showwarning("No Data", "No packets to export!")
            return
        
        filename = filedialog.asksaveasfilename(
            defaultextension=".json",
            filetypes=[("JSON files", "*.json"), ("All files", "*.*")],
            initialfile=f"packet_capture_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
        )
        
        if filename:
            try:
                with open(filename, 'w') as f:
                    json.dump({
                        "capture_time": datetime.now().isoformat(),
                        "total_packets": len(self.packets),
                        "statistics": self.stats,
                        "packets": self.packets
                    }, f, indent=2)
                messagebox.showinfo("Success", f"Data exported to:\n{filename}")
                self.status_bar.config(text=f"Exported {len(self.packets)} packets")
            except Exception as e:
                messagebox.showerror("Export Error", f"Failed to export: {str(e)}")

def main():
    root = tk.Tk()
    app = PacketAnalyzer(root)
    root.mainloop()

if __name__ == "__main__":
    main()