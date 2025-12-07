define($INTERFACE_USERZONE napt-eth1, $INTERFACE_INFERZONE napt-eth2)
define($ADDRESS_USERZONE 10.0.0.1, $ADDRESS_INFERZONE 100.0.0.1)
define($MAC_ADDR_USERZONE 00:00:00:01:03:06, $MAC_ADDR_INFERZONE 00:00:00:01:04:14)
define($TCP_PORT_RANGE 1024-65535)

input_counter_userzone :: AverageCounter;  // User Zone incoming counter
input_counter_inferzone :: AverageCounter;  // Inferencing Zone incoming counter
counter_tcp_userzone :: Counter;      // TCP packets from User Zone
counter_tcp_inferzone :: Counter;     // TCP packets from Inferencing Zone
counter_icmp_userzone :: Counter;     // ICMP packets from User Zone
counter_icmp_inferzone :: Counter;    // ICMP packets from Inferencing Zone
counter_dropped_userzone_other :: Counter;      // Dropped packets from User Zone - other
counter_dropped_userzone_icmp_reply :: Counter; // Dropped packets from User Zone - ICMP reply
counter_dropped_userzone_other_ip :: Counter;   // Dropped packets from User Zone - Other IP
counter_dropped_inferzone_other :: Counter;     // Dropped packets from Inferencing Zone - other
counter_dropped_inferzone_icmp_req :: Counter;  // Dropped packets from Inferencing Zone - ICMP request
counter_dropped_inferzone_other_ip :: Counter;  // Dropped packets from Inferencing Zone - Other IP

FromDevice($INTERFACE_USERZONE, METHOD LINUX, SNIFFER false) -> input_counter_userzone;
FromDevice($INTERFACE_INFERZONE, METHOD LINUX, SNIFFER false) -> input_counter_inferzone;

output_device_userzone :: Queue -> output_counter_userzone :: AverageCounter -> ToDevice($INTERFACE_USERZONE, METHOD LINUX)
output_device_inferzone :: Queue -> output_counter_inferzone :: AverageCounter -> ToDevice($INTERFACE_INFERZONE, METHOD LINUX)

classifier_userzone, classifier_inferzone :: Classifier(
    12/0806 20/0001,  // ARP Request
    12/0806 20/0002,  // ARP Reply
    12/0800,          // IPv4
    -                 // Everything else
);

ip_classifier_inferzone, ip_classifier_userzone :: IPClassifier(
    tcp,                  // TCP
    icmp type echo,       // ICMP Echo Request
    icmp type echo-reply, // ICMP Echo Reply
    -                     // Everything else
);

arp_responder_userzone :: ARPResponder($ADDRESS_USERZONE $MAC_ADDR_USERZONE)
arp_responder_inferzone :: ARPResponder($ADDRESS_INFERZONE $MAC_ADDR_INFERZONE)

arp_querier_userzone :: ARPQuerier($ADDRESS_USERZONE, $MAC_ADDR_USERZONE)
arp_querier_inferzone :: ARPQuerier($ADDRESS_INFERZONE, $MAC_ADDR_INFERZONE)

tcp_translator :: IPRewriter(pattern $ADDRESS_INFERZONE $TCP_PORT_RANGE - - 0 1);
icmp_translator :: ICMPPingRewriter(pattern $ADDRESS_INFERZONE - - - 0 1);

input_counter_userzone -> classifier_userzone;

classifier_userzone[0] -> Print("[UserZone] ARP Request")                       -> arp_responder_userzone -> output_device_userzone; 
classifier_userzone[1] -> Print("[UserZone] ARP Reply")                         -> [1]arp_querier_userzone; 
classifier_userzone[2] -> Print("[UserZone] IP Packet")                         -> Strip(14) -> CheckIPHeader -> ip_classifier_userzone; 
classifier_userzone[3] -> Print("[UserZone] Discard")                           -> counter_dropped_userzone_other -> Discard;

ip_classifier_userzone[0] -> Print("[UserZone] TCP Packet")                     -> counter_tcp_userzone -> tcp_translator[0] -> Print("[UserZone->InferZone] Translated TCP")  -> [0]arp_querier_inferzone -> output_device_inferzone;
ip_classifier_userzone[1] -> Print("[UserZone] ICMP Echo Request")              -> counter_icmp_userzone -> icmp_translator[0] -> Print("[UserZone->InferZone] Translated ICMP") -> [0]arp_querier_inferzone -> output_device_inferzone;
ip_classifier_userzone[2] -> Print("[UserZone] ICMP Echo Reply - Discarded")    -> counter_dropped_userzone_icmp_reply -> Discard;
ip_classifier_userzone[3] -> Print("[UserZone] Other IP - Discarded")           -> counter_dropped_userzone_other_ip -> Discard;

input_counter_inferzone -> classifier_inferzone;

classifier_inferzone[0] -> Print("[InferZone] ARP Request")                       -> arp_responder_inferzone -> output_device_inferzone;
classifier_inferzone[1] -> Print("[InferZone] ARP Reply")                         -> [1]arp_querier_inferzone;
classifier_inferzone[2] -> Print("[InferZone] IP Packet")                         -> Strip(14) -> CheckIPHeader -> ip_classifier_inferzone;
classifier_inferzone[3] -> Print("[InferZone] Discard")                           -> counter_dropped_inferzone_other -> Discard;

ip_classifier_inferzone[0] -> Print("[InferZone] TCP Packet")                     -> counter_tcp_inferzone -> tcp_translator[1] -> Print("[InferZone->UserZone] Translated TCP") -> [0]arp_querier_userzone -> output_device_userzone;
ip_classifier_inferzone[1] -> Print("[InferZone] ICMP Echo Request - Discarded")  -> counter_dropped_inferzone_icmp_req -> Discard;
ip_classifier_inferzone[2] -> Print("[InferZone] ICMP Echo Reply")                -> counter_icmp_inferzone -> icmp_translator[1] -> Print("[InferZone->UserZone] Translated ICMP") -> [0]arp_querier_userzone -> output_device_userzone;
ip_classifier_inferzone[3] -> Print("[InferZone] Other IP - Discarded")           -> counter_dropped_inferzone_other_ip -> Discard;



DriverManager(wait, print > /home/ik2221/ik2221-assign-phase1-team5/results/napt.report "
    =================== NAPT Performance Report ===================
    
    Input Packet Rate (pps):  $(add $(input_counter_userzone.rate) $(input_counter_inferzone.rate))
    Output Packet Rate (pps): $(add $(output_counter_userzone.rate) $(output_counter_inferzone.rate))
    
    Total # of input packets:  $(add $(input_counter_userzone.count) $(input_counter_inferzone.count))
    Total # of output packets: $(add $(output_counter_userzone.count) $(output_counter_inferzone.count))
    
    User Zone Interface ($INTERFACE_USERZONE):
      - TCP packets: $(counter_tcp_userzone.count)
      - ICMP packets: $(counter_icmp_userzone.count)
      
    Inferencing Zone Interface ($INTERFACE_INFERZONE):
      - TCP packets: $(counter_tcp_inferzone.count)
      - ICMP packets: $(counter_icmp_inferzone.count)
    
    Dropped packets: $(add $(counter_dropped_userzone_other.count) 
                         $(counter_dropped_userzone_icmp_reply.count) 
                         $(counter_dropped_userzone_other_ip.count) 
                         $(counter_dropped_inferzone_other.count) 
                         $(counter_dropped_inferzone_icmp_req.count) 
                         $(counter_dropped_inferzone_other_ip.count))
    
    Dropped packets details:
      - User Zone - Other: $(counter_dropped_userzone_other.count)
      - User Zone - ICMP Reply: $(counter_dropped_userzone_icmp_reply.count)
      - User Zone - Other IP: $(counter_dropped_userzone_other_ip.count)
      - Inferencing Zone - Other: $(counter_dropped_inferzone_other.count)
      - Inferencing Zone - ICMP Request: $(counter_dropped_inferzone_icmp_req.count)
      - Inferencing Zone - Other IP: $(counter_dropped_inferzone_other_ip.count)
    =======================================================
    ",
    stop
);