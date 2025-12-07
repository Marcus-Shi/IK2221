define($LOADBALANCER_IP 100.0.0.45)
define($INTERFACE_CLIENT lb1-eth1)
define($INTERFACE_SERVER lb1-eth2)
define($SERVER1_IP 100.0.0.40)
define($SERVER2_IP 100.0.0.41)
define($SERVER3_IP 100.0.0.42)
define($HTTP_PORT 80)

counter_input_packets_client, counter_input_packets_server, counter_output_packets_client, counter_output_packets_server :: AverageCounter;
counter_input_bytes_client, counter_input_bytes_server, counter_output_bytes_client, counter_output_bytes_server :: AverageCounter;
counter_arp_request_from_client, counter_arp_request_from_server, counter_arp_response_to_client, counter_arp_response_to_server :: Counter;
counter_ip_packets_from_client, counter_ip_packets_from_server :: Counter;
counter_tcp_packets_from_client, counter_tcp_packets_from_server :: Counter;
counter_icmp_echo_request, counter_icmp_echo_reply :: Counter;
counter_dropped_non_ip_client, counter_dropped_non_ip_server, counter_dropped_non_tcp_client, counter_dropped_other_tcp_client, counter_dropped_non_tcp_server :: Counter;


FromDevice($INTERFACE_CLIENT, METHOD LINUX, SNIFFER false) -> counter_input_packets_client -> counter_input_bytes_client;
FromDevice($INTERFACE_SERVER, METHOD LINUX, SNIFFER false) -> counter_input_packets_server -> counter_input_bytes_server;

to_client :: Queue -> counter_output_packets_client -> counter_output_bytes_client -> ToDevice($INTERFACE_CLIENT, METHOD LINUX);
to_server :: Queue -> counter_output_packets_server -> counter_output_bytes_server -> ToDevice($INTERFACE_SERVER, METHOD LINUX);

classifier_client, classifier_server :: Classifier(
    12/0806 20/0001, // ARP request
    12/0806 20/0002, // ARP response
    12/0800,         // IPv4
    -                // others
);

ip_classifier_client :: IPClassifier(
    dst $LOADBALANCER_IP and icmp,                // ICMP
    dst $LOADBALANCER_IP port $HTTP_PORT and tcp, // TCP HTTP
    tcp,                                          // Other TCP
    -                                             // others
);

ip_classifier_server :: IPClassifier(
    dst $LOADBALANCER_IP and icmp type echo,   // ICMP to lb
    src port $HTTP_PORT and tcp,               // TCP HTTP
    -                                          // others
);

counter_input_bytes_client -> classifier_client;
counter_input_bytes_server -> classifier_server;

arp_querier_client :: ARPQuerier($LOADBALANCER_IP, $INTERFACE_CLIENT);
arp_querier_server :: ARPQuerier($LOADBALANCER_IP, $INTERFACE_SERVER);
arp_responder_client :: ARPResponder($LOADBALANCER_IP $INTERFACE_CLIENT);
arp_responder_server :: ARPResponder($LOADBALANCER_IP $INTERFACE_SERVER);

icmp_responder_client :: ICMPPingResponder;
icmp_responder_server :: ICMPPingResponder;

ip_packet_client :: GetIPAddress(16) -> CheckIPHeader -> [0]arp_querier_client -> to_client;
ip_packet_server :: GetIPAddress(16) -> CheckIPHeader -> [0]arp_querier_server -> to_server;

round_robin_mapper :: RoundRobinIPMapper(
    $LOADBALANCER_IP - $SERVER1_IP - 0 1,
    $LOADBALANCER_IP - $SERVER2_IP - 0 1,
    $LOADBALANCER_IP - $SERVER3_IP - 0 1
);

ip_rewriter :: IPRewriter(round_robin_mapper);
ip_rewriter[0] -> ip_packet_server;
ip_rewriter[1] -> ip_packet_client;


classifier_client[0] -> counter_arp_request_from_client -> arp_responder_client -> to_client;
classifier_client[1] -> counter_arp_response_to_client -> [1]arp_querier_client;
classifier_client[2] -> counter_ip_packets_from_client -> Strip(14) -> CheckIPHeader -> ip_classifier_client;
classifier_client[3] -> counter_dropped_non_ip_client -> Discard;

ip_classifier_client[0] -> counter_icmp_echo_request -> icmp_responder_client -> ip_packet_client;
ip_classifier_client[1] -> counter_tcp_packets_from_client -> [0]ip_rewriter;
ip_classifier_client[2] -> counter_dropped_other_tcp_client -> Discard;
ip_classifier_client[3] -> counter_dropped_non_tcp_client -> Discard;

classifier_server[0] -> counter_arp_request_from_server -> arp_responder_server -> to_server;
classifier_server[1] -> counter_arp_response_to_server -> [1]arp_querier_server;
classifier_server[2] -> counter_ip_packets_from_server -> Strip(14) -> CheckIPHeader -> ip_classifier_server;
classifier_server[3] -> counter_dropped_non_ip_server -> Discard;

ip_classifier_server[0] -> counter_icmp_echo_reply -> icmp_responder_server -> ip_packet_server;
ip_classifier_server[1] -> counter_tcp_packets_from_server -> [0]ip_rewriter;
ip_classifier_server[2] -> counter_dropped_non_tcp_server -> Discard;

DriverManager(wait, print > /home/ik2221/ik2221-assign-phase1-team5/results/lb1.report "
        =============== Load Balancer Report ===============
        Traffic Summary:
        ------------------------
        Client Input:  $(counter_input_packets_client.count) packets ($(counter_input_bytes_client.count) bytes)
        Server Input:  $(counter_input_packets_server.count) packets ($(counter_input_bytes_server.count) bytes)
        Client Output: $(counter_output_packets_client.count) packets ($(counter_output_bytes_client.count) bytes)
        Server Output: $(counter_output_packets_server.count) packets ($(counter_output_bytes_server.count) bytes)
        
        Packet Rates:
        ------------------------
        Input Rate (pps):  $(add $(counter_input_packets_client.rate) $(counter_input_packets_server.rate))
        Output Rate (pps): $(add $(counter_output_packets_client.rate) $(counter_output_packets_server.rate))
        
        Protocol Breakdown:
        ------------------------
        ARP Requests:     $(add $(counter_arp_request_from_client.count) $(counter_arp_request_from_server.count))
        ARP Responses:    $(add $(counter_arp_response_to_client.count) $(counter_arp_response_to_server.count))
        IP Packets:       $(add $(counter_ip_packets_from_client.count) $(counter_ip_packets_from_server.count))
        TCP Packets:      $(add $(counter_tcp_packets_from_client.count) $(counter_tcp_packets_from_server.count))
        ICMP Echo Req:    $(counter_icmp_echo_request.count)
        ICMP Echo Reply:  $(counter_icmp_echo_reply.count)
        
        Error Statistics:
        ------------------------
        Dropped Non-IP:   $(add $(counter_dropped_non_ip_client.count) $(counter_dropped_non_ip_server.count))
        Dropped Non-TCP:  $(add $(counter_dropped_non_tcp_client.count) $(counter_dropped_other_tcp_client.count) $(counter_dropped_non_tcp_server.count))
        Total Dropped:    $(add $(counter_dropped_non_ip_client.count) $(counter_dropped_non_ip_server.count) $(counter_dropped_non_tcp_client.count) $(counter_dropped_other_tcp_client.count) $(counter_dropped_non_tcp_server.count))
        ====================================================",
stop);