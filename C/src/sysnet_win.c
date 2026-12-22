/*
 * sysnet_win.c — сведения о сети Windows через IP Helper API (iphlpapi.dll):
 * таблица маршрутов (как route print), ARP-таблица (как arp -a), интерфейсы.
 */
#ifdef _WIN32

#include "platform.h"

#include <iphlpapi.h>
#include <stdio.h>
#include <stdlib.h>

#include "adapters.h"

/* UTF-16 → UTF-8 (имена интерфейсов в Windows — «широкие» строки). */
static void wide_to_utf8(const wchar_t *w, char *out, int n)
{
    if (!w || WideCharToMultiByte(CP_UTF8, 0, w, -1, out, n, NULL, NULL) == 0)
        out[0] = 0;
}

/* Все адаптеры одним вызовом GetAdaptersAddresses. Буфер растёт, пока не хватит. */
static IP_ADAPTER_ADDRESSES *get_adapters(void)
{
    ULONG size = 32 * 1024;
    for (int attempt = 0; attempt < 5; attempt++) {
        IP_ADAPTER_ADDRESSES *buf = xmalloc(size);
        ULONG rc = GetAdaptersAddresses(AF_UNSPEC, GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER,
                                        NULL, buf, &size);
        if (rc == ERROR_SUCCESS)
            return buf;
        free(buf);
        if (rc != ERROR_BUFFER_OVERFLOW)
            return NULL;
    }
    return NULL;
}

/* Имя и первый IPv4-адрес интерфейса по его индексу. */
static void iface_by_index(IP_ADAPTER_ADDRESSES *list, DWORD index, char *name, size_t n, ip4_t *addr)
{
    snprintf(name, n, "#%lu", index);
    *addr = 0;
    for (IP_ADAPTER_ADDRESSES *a = list; a; a = a->Next) {
        if (a->IfIndex != index && a->Ipv6IfIndex != index)
            continue;
        wide_to_utf8(a->FriendlyName, name, (int)n);
        for (IP_ADAPTER_UNICAST_ADDRESS *u = a->FirstUnicastAddress; u; u = u->Next)
            if (u->Address.lpSockaddr->sa_family == AF_INET) {
                *addr = ntohl(((struct sockaddr_in *)u->Address.lpSockaddr)->sin_addr.s_addr);
                break;
            }
        return;
    }
}

int sysnet_routes(route_vec *out, char *err, size_t errn)
{
    ULONG size = 0;
    GetIpForwardTable(NULL, &size, TRUE);
    MIB_IPFORWARDTABLE *t = xmalloc(size ? size : sizeof *t);
    DWORD rc = GetIpForwardTable(t, &size, TRUE);
    if (rc == ERROR_NO_DATA) {
        free(t);
        return 0;
    }
    if (rc != NO_ERROR) {
        free(t);
        snprintf(err, errn, "GetIpForwardTable: ошибка %lu", rc);
        return -1;
    }
    IP_ADAPTER_ADDRESSES *ad = get_adapters();
    for (DWORD i = 0; i < t->dwNumEntries; i++) {
        MIB_IPFORWARDROW *row = &t->table[i];
        route_t r;
        memset(&r, 0, sizeof r);
        r.dst = ntohl(row->dwForwardDest); /* в структуре — сетевой порядок байт */
        ip4_t mask = ntohl(row->dwForwardMask);
        while (r.bits < 32 && (mask & (0x80000000u >> r.bits)))
            r.bits++;
        /* Тип 3 (MIB_IPROUTE_TYPE_DIRECT) — сеть подключена напрямую, шлюза нет. */
        if (row->dwForwardType != 3)
            r.gateway = ntohl(row->dwForwardNextHop);
        r.metric = (int)row->dwForwardMetric1;
        iface_by_index(ad, row->dwForwardIfIndex, r.iface, sizeof r.iface, &r.ifaddr);
        vec_push(out, r);
    }
    free(ad);
    free(t);
    return 0;
}

int sysnet_neighbors(neighbor_vec *out, char *err, size_t errn)
{
    ULONG size = 0;
    GetIpNetTable(NULL, &size, TRUE);
    MIB_IPNETTABLE *t = xmalloc(size ? size : sizeof *t);
    DWORD rc = GetIpNetTable(t, &size, TRUE);
    if (rc == ERROR_NO_DATA) {
        free(t);
        return 0;
    }
    if (rc != NO_ERROR) {
        free(t);
        snprintf(err, errn, "GetIpNetTable: ошибка %lu", rc);
        return -1;
    }
    IP_ADAPTER_ADDRESSES *ad = get_adapters();
    for (DWORD i = 0; i < t->dwNumEntries; i++) {
        MIB_IPNETROW *row = &t->table[i];
        if (row->dwType == 2) /* MIB_IPNET_TYPE_INVALID — запись недействительна */
            continue;
        neighbor_t nb;
        memset(&nb, 0, sizeof nb);
        nb.ip = ntohl(row->dwAddr);
        nb.maclen = row->dwPhysAddrLen > 8 ? 8 : (int)row->dwPhysAddrLen;
        memcpy(nb.mac, row->bPhysAddr, (size_t)nb.maclen);
        nb.state = nb.maclen == 0 ? "incomplete" : row->dwType == 3 ? "dynamic" : row->dwType == 4 ? "static" : "other";
        ip4_t unused;
        iface_by_index(ad, row->dwIndex, nb.iface, sizeof nb.iface, &unused);
        vec_push(out, nb);
    }
    free(ad);
    free(t);
    return 0;
}

int sysnet_interfaces(iface_vec *out, char *err, size_t errn)
{
    IP_ADAPTER_ADDRESSES *ad = get_adapters();
    if (!ad) {
        snprintf(err, errn, "GetAdaptersAddresses: не удалось получить список интерфейсов");
        return -1;
    }
    for (IP_ADAPTER_ADDRESSES *a = ad; a; a = a->Next) {
        net_iface ni;
        memset(&ni, 0, sizeof ni);
        ni.index = (int)(a->IfIndex ? a->IfIndex : a->Ipv6IfIndex);
        wide_to_utf8(a->FriendlyName, ni.name, sizeof ni.name);
        ni.maclen = a->PhysicalAddressLength > 8 ? 8 : (int)a->PhysicalAddressLength;
        memcpy(ni.mac, a->PhysicalAddress, (size_t)ni.maclen);
        ni.mtu = a->Mtu == 0xFFFFFFFF ? -1 : (int)a->Mtu; /* у loopback MTU не задан */
        ni.up = a->OperStatus == IfOperStatusUp;

        /* Флаги — как у net.Interfaces в Go: по типу интерфейса. */
        bool bc = false, lo = false, p2p = false;
        switch (a->IfType) {
        case 6:   /* Ethernet */
        case 9:   /* Token Ring */
        case 71:  /* Wi-Fi */
        case 144: /* IEEE 1394 */
            bc = true;
            break;
        case 23:  /* PPP */
        case 131: /* туннель */
            p2p = true;
            break;
        case IF_TYPE_SOFTWARE_LOOPBACK:
            lo = true;
            break;
        case 37: /* ATM */
            bc = p2p = true;
            break;
        }
        snprintf(ni.flags, sizeof ni.flags, "%s%s%s%s%s", ni.up ? "up, running, " : "", lo ? "loopback, " : "",
                 bc ? "broadcast, " : "", (bc || lo || p2p) ? "multicast, " : "", p2p ? "pointtopoint, " : "");
        size_t fl = strlen(ni.flags);
        if (fl >= 2)
            ni.flags[fl - 2] = 0; /* убираем последнюю ", " */

        for (IP_ADAPTER_UNICAST_ADDRESS *u = a->FirstUnicastAddress; u; u = u->Next) {
            if_addr ia;
            memset(&ia, 0, sizeof ia);
            ia.family = u->Address.lpSockaddr->sa_family;
            ia.bits = u->OnLinkPrefixLength;
            if (ia.family == AF_INET)
                memcpy(ia.addr, &((struct sockaddr_in *)u->Address.lpSockaddr)->sin_addr, 4);
            else if (ia.family == AF_INET6)
                memcpy(ia.addr, &((struct sockaddr_in6 *)u->Address.lpSockaddr)->sin6_addr, 16);
            else
                continue;
            vec_push(&ni.addrs, ia);
        }
        vec_push(out, ni);
    }
    free(ad);
    return 0;
}

#endif /* _WIN32 */
