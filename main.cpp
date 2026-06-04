#include <pcap.h>
#include <cstdio>
#include <cstring>
#include <cstdint>
#include <unistd.h>
#include <arpa/inet.h>
#include <sys/socket.h>
#include <sys/ioctl.h>
#include <net/if.h>
#include <algorithm>
#include <unordered_map>
#include <vector>
#include <string>


//기타 정의
#define ETH_IP 0x0800
#define FIN 0x01 //정상 종료
#define RST 0x04 //강제 초기화
#define ACK 0x10 //응답 확인

#pragma pack(push, 1)

//구조체 정의
struct EthHdr{
    uint8_t dmac[6],smac[6];
    uint16_t type;
};
struct IpHdr {
    uint8_t vhl, tos;
    uint16_t len, id, off;
    uint8_t ttl, proto;
    uint16_t sum;
    uint32_t sip, dip;
};

struct TcpHdr {
    uint16_t sport, dport;
    uint32_t seq, ack;
    uint8_t off, flags;
    uint16_t win, sum, urp;
};

//체크섬 계산
struct PseudoHdr {
    uint32_t sip, dip;
    uint8_t zero, proto;
    uint16_t len;
};

#pragma pack(pop)

uint8_t mymac[6];
pcap_t* handle;
int rawsock; //raw socket 식별번호 

std::unordered_map<std::string, std::vector<uint8_t>> tls_buf;
//패킷 정리용

//16비트 단위로 결합 
uint32_t sum_16(const void* buf, int len) {
    uint32_t sum = 0;
    uint16_t* p = (uint16_t*)buf;
    while (len > 1) {
        sum += *p++;
        len -= 2;
    }
    if (len == 1) {
        sum += *(uint8_t*)p;
    }
    return sum;
}

//ip 헤더 checksum용 함수 
uint16_t checksum(const void* buf, int len) {
    uint32_t sum = sum_16(buf, len);
    while (sum >> 16) {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    return ~sum;
}


//tcp checksum 계산
uint16_t tcp_checksum(IpHdr* ip, TcpHdr* tcp, const uint8_t* data, int data_len) {
    PseudoHdr ph = { ip->sip, ip->dip, 0, IPPROTO_TCP, htons(sizeof(TcpHdr) + data_len) };
    uint32_t sum = sum_16(&ph, sizeof(ph)) // 가상 헤더 합           
                 + sum_16(tcp, sizeof(TcpHdr)) // tcp 헤더 합           
                 + (data_len > 0 ? sum_16(data, data_len) : 0); //gttp헤더 합 
    while (sum >> 16) {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    return ~sum;
}

//get mac 
bool get_mac(const char* dev){
    struct ifreq ifr{};
    strncpy(ifr.ifr_name, dev, IFNAMSIZ - 1);
    int s = socket(AF_INET, SOCK_DGRAM, 0);
    bool success=(s>=0&&ioctl(s,SIOCGIFHWADDR,&ifr)==0);
    if(success){
        memcpy(mymac,ifr.ifr_hwaddr.sa_data,6);
    }
    if (s >= 0) close(s);
    return success;
}

void send_forward_rst(EthHdr*oe, IpHdr* oi, TcpHdr*ot, int data_len){
    uint8_t buf[sizeof(EthHdr)+sizeof(IpHdr)+sizeof(TcpHdr)]{};
    EthHdr* eth=(EthHdr*)buf;
    IpHdr* ip =(IpHdr*)(eth+1);
    TcpHdr* tcp=(TcpHdr*)(ip+1);

    //ethernet 
    *eth=*oe;
    memcpy(eth->smac, mymac, 6);

    //ip
    //struct IpHdr { uint8_t vhl, tos; uint16_t len, id, off; uint8_t ttl, proto; uint16_t sum; uint32_t sip, dip; };
    *ip={0x45,0,htons(sizeof(IpHdr)+sizeof(TcpHdr)),0,0,oi->ttl,IPPROTO_TCP,0,oi->sip,oi->dip};
    ip->sum=checksum((uint8_t*)ip,sizeof(IpHdr));

    //tcp
    *tcp = {ot->sport, ot->dport, htonl(ntohl(ot->seq) + data_len), ot->ack, (uint8_t)((sizeof(TcpHdr) / 4) << 4), RST | ACK, 0, 0, 0};
    tcp->sum=tcp_checksum(ip,tcp,nullptr,0);

    pcap_sendpacket(handle, buf, sizeof(buf));
}

//역방향 -> RST과정 추가 
void send_backward_rst(IpHdr* oi, TcpHdr* ot, int data_len) {
    uint8_t buf[sizeof(IpHdr) + sizeof(TcpHdr)]{};

    IpHdr* ip = (IpHdr*)buf;
    TcpHdr* tcp = (TcpHdr*)(ip + 1);

    *ip = {0x45,0,htons(sizeof(IpHdr) + sizeof(TcpHdr)),0,0,128,IPPROTO_TCP,0,oi->dip,oi->sip};
    ip->sum = checksum(ip, sizeof(IpHdr));

    *tcp = {ot->dport,ot->sport,ot->ack,htonl(ntohl(ot->seq) + data_len),(uint8_t)((sizeof(TcpHdr) / 4) << 4),RST | ACK,0,0,0};

    tcp->sum = tcp_checksum(ip, tcp, nullptr, 0);

    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = ip->dip;

    sendto(rawsock, buf, sizeof(buf), 0, (sockaddr*)&addr, sizeof(addr));
}



uint16_t read16(const uint8_t* p) {
    return ((uint16_t)p[0] << 8) | p[1];
}

uint32_t read24(const uint8_t* p) {
    return ((uint32_t)p[0] << 16) | ((uint32_t)p[1] << 8) | p[2];
}

//sni 도메인 꺼내기
bool get_sni(const uint8_t* d, int len, std::string& sni) {
    int p = 0;

    auto need = [&](int n) {
        return p + n <= len;
    };
    //첫 바이트 0x16 handshake 확인
    if (!need(5) || d[p] != 0x16) return false; 
    p += 3;
    //레코드 길이 
    int record_len = read16(d + p);
    p += 2;
    //실제 전달된 패킷이랑 레코드 비교 
    if (len < 5 + record_len) return false;

    //handshake type 확인 0x01
    if (!need(4) || d[p] != 0x01) return false; 
    p++;
    //3바이트 읽기 
    int hello_len = read24(d + p);
    p += 3;
    //Client Hello보다 패킷이 짧으면 종료
    if (p + hello_len > len) return false;

    //client version(2)+random(32)
    if (!need(34)) return false;
    p += 34; 
    //session id 건너뛰기
    if (!need(1)) return false;
    p += 1 + d[p];
    //암호화 방식 목록 건너뛰기
    if (!need(2)) return false;
    p += 2 + read16(d + p);
    //압축 방식 건너뛰기 
    if (!need(1)) return false;
    p += 1 + d[p];

    if (!need(2)) return false;
    //확장 영역 처리 
    int ext_end = p + 2 + read16(d + p);
    p += 2;
    if (ext_end > len) return false;
    //각 확장 블록 처리 
    while (p + 4 <= ext_end) {
        //block 종류, size확인 (type:2,length2)
        int type = read16(d + p);
        int size = read16(d + p + 2);
        p += 4;
        if (p + size > ext_end) return false;
        if (type == 0x0000) {
            //sni : list length(2)+type(1)+length(2)...
            int q = p + 2;
            while (q + 3 <= p + size) {
                //sni 내부 읽기 
                int name_type = d[q++];
                int name_len = read16(d + q);
                q += 2;
                if (q + name_len > p + size) return false;
                if (name_type == 0x00) {
                    sni.assign((const char*)d + q, name_len);//도메인 주소 확인 
                    return true;
                }
                q += name_len;
            }
        }

        p += size;
    }

    return false;
}

//연결 확인용 값 생성 
std::string key_of(IpHdr* ip, TcpHdr* tcp) {
    char buf[128];

    snprintf(
        buf,
        sizeof(buf),
        "%u:%u-%u:%u",
        ip->sip,
        tcp->sport,
        ip->dip,
        tcp->dport
    );

    return std::string(buf);
}

//패킷 분석용 
void check_packet(const uint8_t* packet, int caplen, const char* server_name) {
    int eth_len = sizeof(EthHdr);

    if (caplen < (int)(sizeof(EthHdr) + sizeof(IpHdr))) return;
    //ehternet 헤더 검사
    EthHdr* eth = (EthHdr*)packet;
    if (ntohs(eth->type) != ETH_IP) return;
    //ip 헤더 검사
    IpHdr* ip = (IpHdr*)(packet + eth_len);
    int ip_hl = (ip->vhl & 0x0f) * 4;

    if (ip_hl < 20) return;
    if (ip->proto != IPPROTO_TCP) return;
    //tcp 헤더 검사 
    TcpHdr* tcp = (TcpHdr*)((uint8_t*)ip + ip_hl);
    int tcp_hl = ((tcp->off >> 4) & 0x0f) * 4;

    if (tcp_hl < 20) return;

    int data_len = ntohs(ip->len) - ip_hl - tcp_hl;
    if (data_len <= 0) return;

    uint8_t* data = (uint8_t*)tcp + tcp_hl;
    //패킷 처리
    std::string key = key_of(ip, tcp);
    auto& buf = tls_buf[key];

    if (buf.size() > 8192) buf.clear();

    buf.insert(buf.end(), data, data + data_len);
    //sni 파싱
    std::string sni;
    if (!get_sni(buf.data(), buf.size(), sni)) return;

    printf("SNI: %s\n", sni.c_str());

    if (sni == server_name) {
        printf("BLOCK: %s\n", sni.c_str());

        send_forward_rst(eth, ip, tcp, data_len);
        send_backward_rst(ip, tcp, data_len);
    }

    tls_buf.erase(key);
}

int main(int argc, char* argv[]) {
    if (argc != 3) {
        printf("syntax : tls-block <interface> <server name>\n");
        printf("sample : tls-block wlan0 naver.com\n");
        return -1;
    }

    const char* dev = argv[1];
    const char* server_name = argv[2];

    if (!get_mac(dev)) return -1;

    rawsock = socket(AF_INET, SOCK_RAW, IPPROTO_RAW);
    if (rawsock < 0) return -1;

    int opt = 1;
    setsockopt(rawsock, IPPROTO_IP, IP_HDRINCL, &opt, sizeof(opt));

    char errbuf[PCAP_ERRBUF_SIZE];
    handle = pcap_open_live(dev, BUFSIZ, 1, 1, errbuf);
    if (!handle) return -1;

    bpf_program fp;
    if (pcap_compile(handle, &fp, "tcp port 443", 1, PCAP_NETMASK_UNKNOWN) < 0)
        return -1;

    if (pcap_setfilter(handle, &fp) < 0)
        return -1;

    pcap_freecode(&fp);

    pcap_pkthdr* header;
    const u_char* packet;

    while (pcap_next_ex(handle, &header, &packet) >= 0)
        check_packet(packet, header->caplen, server_name);

    pcap_close(handle);
    close(rawsock);

    return 0;
}
