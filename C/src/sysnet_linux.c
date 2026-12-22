/*
 * sysnet_linux.c — сведения о сети Linux: /proc/net/route, /proc/net/arp,
 * getifaddrs() для интерфейсов.
 */
#ifndef _WIN32

#include "platform.h"

#include <ifaddrs.h>
#include <net/if.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>

#ifdef __linux__
#  include <netpacket/packet.h>
#endif

#include "adapters.h"

/* Первый IPv4-адрес интерфейса по имени. */
static ip4_t iface_ipv4(const char *name)
{
    struct ifaddrs *list, *a;
    ip4_t ip = 0;
    if (getifaddrs(&list) != 0)
        return 0;
    for (a = list; a; a = a->ifa_next)
        if (a->ifa_addr && a->ifa_addr->sa_family == AF_INET && strcmp(a->ifa_name, name) == 0) {
            ip = ntohl(((struct sockaddr_in *)a->ifa_addr)->sin_addr.s_addr);
            break;
        }
    freeifaddrs(list);
    return ip;
}

/*
 * /proc/net/route:
 *   Iface Destination Gateway Flags RefCnt Use Metric Mask MTU Window IRTT
 *   eth0  00000000    0101A8C0 0003  0      0   100    00000000 ...
 * Адреса — hex в порядке байт процессора, т. е. это уже сетевой порядок,
 * прочитанный как число: ntohl() переводит в наш формат.
 */
int sysnet_routes(route_vec *out, char *err, size_t errn)
{
#ifdef __linux__
    FILE *f = fopen("/proc/net/route", "r");
    if (!f) {
        snprintf(err, errn, "чтение /proc/net/route: %s", strerror(errno));
        return -1;
    }
    char line[512];
    if (!fgets(line, sizeof line, f)) { /* заголовок */
        fclose(f);
        return 0;
    }
    while (fgets(line, sizeof line, f)) {
        char ifname[64];
        unsigned dst, gw, flags, mask;
        int refcnt, use, metric;
        if (sscanf(line, "%63s %x %x %x %d %d %d %x", ifname, &dst, &gw, &flags, &refcnt, &use, &metric, &mask) != 8)
            continue;
        route_t r;
        memset(&r, 0, sizeof r);
        r.dst = ntohl(dst);
        ip4_t m = ntohl(mask);
        while (r.bits < 32 && (m & (0x80000000u >> r.bits)))
            r.bits++;
        if (flags & 0x2) /* RTF_GATEWAY */
            r.gateway = ntohl(gw);
        r.metric = metric;
        str_copy(r.iface, sizeof r.iface, ifname);
        r.ifaddr = iface_ipv4(ifname);
        vec_push(out, r);
    }
    fclose(f);
    return 0;
#else
    (void)out;
    snprintf(err, errn, "не поддерживается на этой ОС");
    return -1;
#endif
}

/*
 * /proc/net/arp:
 *   IP address   HW type  Flags  HW address         Mask  Device
 *   192.168.1.1  0x1      0x2    aa:bb:cc:dd:ee:ff  *     eth0
 * Flags: 0x2 — запись полная, 0x4 — статическая.
 */
int sysnet_neighbors(neighbor_vec *out, char *err, size_t errn)
{
#ifdef __linux__
    FILE *f = fopen("/proc/net/arp", "r");
    if (!f) {
        snprintf(err, errn, "чтение /proc/net/arp: %s", strerror(errno));
        return -1;
    }
    char line[512];
    if (!fgets(line, sizeof line, f)) {
        fclose(f);
        return 0;
    }
    while (fgets(line, sizeof line, f)) {
        char ip[64], hwtype[16], mac[64], mask[16], dev[64];
        unsigned flags;
        if (sscanf(line, "%63s %15s %x %63s %15s %63s", ip, hwtype, &flags, mac, mask, dev) != 6)
            continue;
        neighbor_t nb;
        memset(&nb, 0, sizeof nb);
        if (!ip4_parse(ip, &nb.ip))
            continue;
        unsigned b[6];
        if (sscanf(mac, "%x:%x:%x:%x:%x:%x", &b[0], &b[1], &b[2], &b[3], &b[4], &b[5]) == 6) {
            for (int i = 0; i < 6; i++)
                nb.mac[i] = (uint8_t)b[i];
            nb.maclen = 6;
        }
        nb.state = (flags & 0x4) ? "static" : (flags & 0x2) ? "dynamic" : "incomplete";
        str_copy(nb.iface, sizeof nb.iface, dev);
        vec_push(out, nb);
    }
    fclose(f);
    return 0;
#else
    (void)out;
    snprintf(err, errn, "не поддерживается на этой ОС");
    return -1;
#endif
}

static net_iface *find_or_add(iface_vec *v, const char *name)
{
    for (size_t i = 0; i < v->len; i++)
        if (strcmp(v->data[i].name, name) == 0)
            return &v->data[i];
    net_iface ni;
    memset(&ni, 0, sizeof ni);
    str_copy(ni.name, sizeof ni.name, name);
    ni.index = (int)if_nametoindex(name);
    vec_push(v, ni);
    return &v->data[v->len - 1];
}

int sysnet_interfaces(iface_vec *out, char *err, size_t errn)
{
    struct ifaddrs *list;
    if (getifaddrs(&list) != 0) {
        snprintf(err, errn, "getifaddrs: %s", strerror(errno));
        return -1;
    }
    int sock = socket(AF_INET, SOCK_DGRAM, 0); /* для ioctl(SIOCGIFMTU) */

    for (struct ifaddrs *a = list; a; a = a->ifa_next) {
        net_iface *ni = find_or_add(out, a->ifa_name);
        unsigned fl = a->ifa_flags;
        ni->up = (fl & IFF_UP) != 0;
        snprintf(ni->flags, sizeof ni->flags, "%s%s%s%s%s%s", fl & IFF_UP ? "up, " : "",
                 fl & IFF_RUNNING ? "running, " : "", fl & IFF_LOOPBACK ? "loopback, " : "",
                 fl & IFF_BROADCAST ? "broadcast, " : "", fl & IFF_MULTICAST ? "multicast, " : "",
                 fl & IFF_POINTOPOINT ? "pointtopoint, " : "");
        size_t l = strlen(ni->flags);
        if (l >= 2)
            ni->flags[l - 2] = 0; /* убираем последнюю ", " */

        if (sock >= 0 && ni->mtu == 0) {
            struct ifreq ifr;
            memset(&ifr, 0, sizeof ifr);
            str_copy(ifr.ifr_name, sizeof ifr.ifr_name, a->ifa_name);
            if (ioctl(sock, SIOCGIFMTU, &ifr) == 0)
                ni->mtu = ifr.ifr_mtu;
        }
        if (!a->ifa_addr)
            continue;
        int fam = a->ifa_addr->sa_family;
#ifdef __linux__
        if (fam == AF_PACKET) { /* запись канального уровня — отсюда MAC-адрес */
            struct sockaddr_ll *ll = (struct sockaddr_ll *)a->ifa_addr;
            ni->maclen = ll->sll_halen > 8 ? 8 : ll->sll_halen;
            memcpy(ni->mac, ll->sll_addr, (size_t)ni->maclen);
            continue;
        }
#endif
        if_addr ia;
        memset(&ia, 0, sizeof ia);
        ia.family = fam;
        if (fam == AF_INET) {
            memcpy(ia.addr, &((struct sockaddr_in *)a->ifa_addr)->sin_addr, 4);
            if (a->ifa_netmask) {
                ip4_t m = ntohl(((struct sockaddr_in *)a->ifa_netmask)->sin_addr.s_addr);
                while (ia.bits < 32 && (m & (0x80000000u >> ia.bits)))
                    ia.bits++;
            }
        } else if (fam == AF_INET6) {
            memcpy(ia.addr, &((struct sockaddr_in6 *)a->ifa_addr)->sin6_addr, 16);
            if (a->ifa_netmask) {
                const uint8_t *m = ((struct sockaddr_in6 *)a->ifa_netmask)->sin6_addr.s6_addr;
                for (int i = 0; i < 16; i++)
                    for (int bit = 7; bit >= 0 && (m[i] >> bit & 1); bit--)
                        ia.bits++;
            }
        } else {
            continue;
        }
        vec_push(&ni->addrs, ia);
    }
    if (sock >= 0)
        close(sock);
    freeifaddrs(list);
    return 0;
}

#endif /* !_WIN32 */
