from textual.app import App, ComposeResult
from textual.app import Binding
from textual.widgets import Static, Footer, Header, DataTable, Tabs, TabPane
from textual.containers import Horizontal, Vertical

class Dragon3App(App):
    BINDINGS = [
        Binding(key="q", action="quit", description="Quit the app"),
        Binding(
            key="question_mark",
            action="help",
            description="Show help screen",
            key_display="?",
        ),
    ]
    
    def compose(self) -> ComposeResult:
        yield Header()

        with Horizontal():
            yield NetworkTable(id="networks")
            yield DetailPanel(id="details")

        yield Footer()

    def on_mount(self) -> None:
        self.theme = "tokyo-night"
        self.title = "Dragon3"
        self.sub_title = "WPA3 Audit Tool"

class NetworkTable(DataTable):
    def on_mount(self):
        self.add_columns("SSID","BSSID","Security","PMF","Risk")
    
    def update_networks(self, networks):
        self.clear

        for net in networks:
            self.add_row(
                net.ssid,
                net.bssid,
                net.mode,
                net.pmf_summary,
                f"{net.risk_score} ({net.risk_level})",
            )

class DetailPanel(Vertical):
    def compose(self):
        with Tabs():
            yield TabPane("Summary", SummaryView())
            yield TabPane("Seucrity", SecurityView())
            yield TabPane("Frames",FrameView())
            yield TabPane("Active",ActiveView())

class SummaryView(Static):
    def update(self, net):
        self.update(f"""
                    SSID: {net.ssid}
                    BSSID: {net.bssid}
                    Channel: {net.channel}

                    Mode: {net.mode}
                    PMF: {net.pmf_summary}
                    RSNE: {"Yes" if net.rsnxe else "No"}

                    Risk Score: {net.risk_score}
                    """)

class SecurityView(Static):
    def update(self, net):
        self.update(f"""
                    AKM Suites: - {'\n - '.join(net.akms)}
                    Pairwise Ciphers: - {'\n -'.join(net.pairwise_ciphers)}
                    Group Cipher: {net.group_cipher}
                    SAE H2E: {"Supported" if net.sae_h2e else "Not supported"}
                    Transition Mode: {"Yes" if net.is_transition else "No"}
                    """)
        
class FrameView(Static):
    def update(self, net):
        self.update(f"""
                    Beacon:
                    ProbResq:
                    AssocResp
                    Auth SAE Commit
                    """)

class ActiveView(Static):
    def update(self, net):
        self.update(f"""
                    Probe: 
                    Association Tests:
                    PMF Test:
                    Verdict:
                    """)

class FindingsView(Static):
    def update(self,net):
        findings = "\n".join(f"[!] {f}" for f in net.findings)

        self.update(f"""
                    Risk Level: {net.risk_level}
                    Findings: {findings if findings else "None"}
                    """)

if __name__ == "__main__":
    app = Dragon3App()
    app.run()