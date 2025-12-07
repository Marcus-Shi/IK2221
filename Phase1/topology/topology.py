from mininet.topo import Topo
from mininet.net import Mininet
from mininet.node import Switch
from mininet.cli import CLI
from mininet.node import RemoteController, OVSController, Controller
from mininet.node import OVSSwitch
import subprocess
import signal
import os
import time

class MyTopo(Topo):
    def __init__(self):

        # Initialize topology
        Topo.__init__(self)

        # Here you initialize hosts, web servers and switches
        # (There are sample host, switch and link initialization,  you can rewrite it in a way you prefer)
        ### UPDATE THIS PART AS YOU SEE FIT ###
        # This is a simple implementation of a simple networl
        # # Initialize hosts
        # h1 = self.addHost('h1', ip='100.0.0.10/24')
        # h2 = self.addHost('h2', ip='100.0.0.11/24')

        # # Initial switches
        # sw1 = self.addSwitch('sw1', dpid="1")

        # # Defining links
        # self.addLink(h1, sw1)
        # self.addLink(h2, sw1)

        # This is the implementation of the topology for the project
        # Please update the IP addresses to the correct ones
        # You can update the topology as you see fit

        # Initialize hosts for user zone
        h1 = self.addHost('h1', ip='10.0.0.50/24')
        h2 = self.addHost('h2', ip='10.0.0.51/24')
        # Initialize switch for user zone
        s1 = self.addSwitch('s1', dpid="1")
        # Connect hosts to switch
        self.addLink(h1, s1)
        self.addLink(h2, s1)

        # Initialize napt between user zone and inferencing zone
        napt = self.addSwitch('napt', dpid="4") # dpid is 4 because we have 3 normal switches in the topology
        # Connect user zone switch to napt
        self.addLink(s1, napt)

        # Initalize access switch for inferencing zone
        s2 = self.addSwitch('s2', dpid="2")
        # Connect napt to access switch
        self.addLink(napt, s2)

        # Initialize ids switch for inferencing zone
        ids = self.addSwitch('ids', dpid="5") # dpid is 5 because we have 3 normal switches and 1 napt switch in the topology
        # Connect access switch to ids switch
        self.addLink(s2, ids)

        # Create inspection server for inferencing zone
        # TODO: Change IP to correct IP
        # insp = self.addHost('insp', ip='10.0.0.30/24')
        insp = self.addHost('insp', ip='100.0.0.30/24')
        
        # Connect inspection server to ids switch
        self.addLink(insp, ids)

        # Create load balancer for inferencing zone
        lb1 = self.addSwitch('lb1', dpid="6")
        # Connect ids switch to load balancer
        self.addLink(ids, lb1)

        # Create switch to connect load balancer to inferencing servers
        s3 = self.addSwitch('s3', dpid="3")
        # Connect load balancer to switch
        self.addLink(lb1, s3)

        # Create inferencing servers 
        # TODO: Change IPs to correct IPs
        # llm1 = self.addHost('llm1', ip='10.0.0.40/24')
        # llm2 = self.addHost('llm2', ip='10.0.0.41/24')
        # llm3 = self.addHost('llm3', ip='10.0.0.42/24')

        llm1 = self.addHost('llm1', ip='100.0.0.40/24')
        llm2 = self.addHost('llm2', ip='100.0.0.41/24')
        llm3 = self.addHost('llm3', ip='100.0.0.42/24')

        # Connect inferencing servers to switch
        self.addLink(llm1, s3)
        self.addLink(llm2, s3)
        self.addLink(llm3, s3)

def startup_services(net):
    # Start http services and executing commands you require on each host...
    
    h1 = net.get('h1') 
    h2 = net.get('h2')
    # default routes for 2 hosts to point to napt
    h1.cmd('ip route add default via 10.0.0.1')
    h2.cmd('ip route add default via 10.0.0.1')
    
    # inspection server to capture packets
    insp = net.get('insp')
    # tcpdump on the inspection server to capture packets
    insp.cmd('tcpdump -i insp-eth0 -w /tmp/ids_capture.pcap &') # & means running in the backend
    
    
    llm1 = net.get('llm1')
    llm2 = net.get('llm2')
    llm3 = net.get('llm3')
    
    # Set default routes for LLM servers
    llm1.cmd('ip route add default via 100.0.0.1')
    llm2.cmd('ip route add default via 100.0.0.1')
    llm3.cmd('ip route add default via 100.0.0.1')
    
    # Create multiple sample HTML pages in llm servers
    for i, llm in enumerate([llm1, llm2, llm3], 1):
        llm.cmd('mkdir -p /tmp/www')
        
        # 创建HTML内容
        llm.cmd(f'''echo "<html><body>
<h1>LLM Inference Server {i}</h1>
<pre>
 _____________________
|                     |
|   Welcome to LLM    |
|    Server #{i}      |
|                     |
|                     |
|  GET | POST | PUT   |
|  DELETE | OPTIONS   |
|_____________________|
</pre>
<p>This is a test page for the LLM inference service.</p>
<p>This server supports GET, POST, PUT, DELETE, HEAD and OPTIONS requests.</p>
<p>Server ID: {i}</p>
</body></html>" > /tmp/www/index.html''')
        
        # 创建并启动自定义HTTP服务器
        llm.cmd(f"""cd /tmp/www && python3 -c '
import http.server, socketserver, json, cgi, sys
class CustomHandler(http.server.SimpleHTTPRequestHandler):
    def do_GET(self): super().do_GET()
    def do_HEAD(self): super().do_HEAD()
    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        data = self.rfile.read(length).decode("utf-8")
        self.send_response(200)
        self.send_header("Content-type", "application/json")
        self.end_headers()
        content_type = self.headers.get("Content-Type", "")
        if "json" in content_type.lower():
            try: processed_data = json.loads(data)
            except: processed_data = {{"raw": data}}
            response = {{"status": "success", "method": "POST", "received": processed_data, "server_id": "{i}"}}
        else:
            response = {{"status": "success", "method": "POST", "received": data, "server_id": "{i}"}}
        self.wfile.write(json.dumps(response).encode())
    def do_PUT(self):
        length = int(self.headers.get("Content-Length", 0))
        data = self.rfile.read(length).decode("utf-8")
        self.send_response(200)
        self.send_header("Content-type", "application/json")
        self.end_headers()
        response = {{"status": "success", "method": "PUT", "received": data, "server_id": "{i}"}}
        self.wfile.write(json.dumps(response).encode())
    def do_DELETE(self):
        self.send_response(200)
        self.send_header("Content-type", "application/json")
        self.end_headers()
        response = {{"status": "success", "method": "DELETE", "path": self.path, "server_id": "{i}"}}
        self.wfile.write(json.dumps(response).encode())
    def do_OPTIONS(self):
        self.send_response(200)
        self.send_header("Allow", "GET, POST, PUT, DELETE, HEAD, OPTIONS")
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE")
        self.send_header("Access-Control-Allow-Headers", "Content-Type")
        self.end_headers()
print("Starting HTTP server with custom methods support for Server {i}...")
httpd = socketserver.TCPServer(("", 80), CustomHandler)
httpd.serve_forever()' > /dev/null 2>&1 &""")
    
    print("All services started successfully with HTTP capabilities (GET, POST, PUT, DELETE, HEAD, OPTIONS)")


# topos = {'mytopo': (lambda: MyTopo())}

if __name__ == "__main__":

    # Create topology
    topo = MyTopo()

    ctrl = RemoteController("c0", ip="127.0.0.1", port=6633)

    # Create the network
    net = Mininet(topo=topo,
                  switch=OVSSwitch,
                  controller=ctrl,
                  autoSetMacs=True,
                  autoStaticArp=True,
                  build=True,
                  cleanup=True)

    startup_services(net)
    # Start the network
    net.start()

    # Start the CLI
    CLI(net)

    # You may need some commands before stopping the network! If you don't, leave it empty
    ### COMPLETE THIS PART ###
    net.stop()