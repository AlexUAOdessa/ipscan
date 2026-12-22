package presenter

import (
	"encoding/json"
	"io"
	"net/netip"
	"strconv"
	"time"

	"netprobe/internal/domain"
)

// JSON выводит результаты в формате JSON (ключ --json) — для обработки
// скриптами, jq, импорта в другие системы.
//
// Потоковые события (ответы пинга, прыжки трассировки) накапливаются и
// выводятся одним документом в конце.
type JSON struct {
	w io.Writer

	pingHost string
	replies  []pingReplyDTO

	traceHost string
	traceIP   netip.Addr
	hops      []hopDTO
}

// NewJSON создаёт JSON-вывод в w.
func NewJSON(w io.Writer) *JSON { return &JSON{w: w} }

func (j *JSON) write(v any) {
	enc := json.NewEncoder(j.w)
	enc.SetIndent("", "  ")
	_ = enc.Encode(v)
}

// millis — длительность в миллисекундах (число с дробной частью) вместо
// наносекунд, которые encoding/json выдал бы для time.Duration.
type millis time.Duration

func (m millis) MarshalJSON() ([]byte, error) {
	return strconv.AppendFloat(nil, float64(m)/float64(time.Millisecond), 'f', 3, 64), nil
}

// ---------- сканирование ----------

type hostDTO struct {
	IP    netip.Addr   `json:"ip"`
	Port  uint16       `json:"port,omitempty"`
	State domain.State `json:"state"`
	RTT   millis       `json:"rtt_ms,omitempty"`
	Name  string       `json:"name,omitempty"`
	Info  string       `json:"info,omitempty"`
}

// Scan выводит отчёт сканирования.
func (j *JSON) Scan(r domain.ScanReport) {
	hosts := make([]hostDTO, 0, len(r.Results))
	for _, h := range r.Results {
		hosts = append(hosts, hostDTO{h.IP, h.Port, h.State, millis(h.RTT), h.Name, h.Info})
	}
	j.write(struct {
		Kind        domain.ScanKind `json:"kind"`
		Ports       []uint16        `json:"ports,omitempty"`
		Targets     uint64          `json:"targets"`
		Probes      uint64          `json:"probes"`
		ElapsedMS   millis          `json:"elapsed_ms"`
		Interrupted bool            `json:"interrupted,omitempty"`
		Results     []hostDTO       `json:"results"`
	}{r.Kind, r.Ports, r.Targets, r.Probes, millis(r.Elapsed), r.Interrupted, hosts})
}

// ---------- пинг ----------

type pingReplyDTO struct {
	Seq    int               `json:"seq"`
	From   string            `json:"from,omitempty"`
	Status domain.EchoStatus `json:"status"`
	RTT    millis            `json:"rtt_ms,omitempty"`
	Error  string            `json:"error,omitempty"`
}

// PingStart запоминает цель.
func (j *JSON) PingStart(host string, _ netip.Addr, _ int) { j.pingHost = host }

// PingReply накапливает ответ.
func (j *JSON) PingReply(r domain.PingReply) {
	d := pingReplyDTO{Seq: r.Seq, Status: r.Result.Status, RTT: millis(r.Result.RTT)}
	if r.Result.From.IsValid() {
		d.From = r.Result.From.String()
	}
	if r.Err != nil {
		d.Error = r.Err.Error()
	}
	j.replies = append(j.replies, d)
}

// PingDone выводит всё одним документом.
func (j *JSON) PingDone(s domain.PingStats) {
	j.write(struct {
		Host     string         `json:"host"`
		IP       netip.Addr     `json:"ip"`
		Sent     int            `json:"sent"`
		Received int            `json:"received"`
		Loss     float64        `json:"loss_percent"`
		Min      millis         `json:"min_ms"`
		Avg      millis         `json:"avg_ms"`
		Max      millis         `json:"max_ms"`
		StdDev   millis         `json:"stddev_ms"`
		Replies  []pingReplyDTO `json:"replies"`
	}{j.pingHost, s.Target, s.Sent, s.Received, s.Loss(), millis(s.Min), millis(s.Avg), millis(s.Max), millis(s.StdDev), j.replies})
}

// ---------- трассировка ----------

type probeDTO struct {
	From   string            `json:"from,omitempty"`
	Status domain.EchoStatus `json:"status"`
	RTT    millis            `json:"rtt_ms,omitempty"`
}

type hopHostDTO struct {
	IP   netip.Addr `json:"ip"`
	Name string     `json:"name,omitempty"`
}

type hopDTO struct {
	TTL    int          `json:"ttl"`
	Hosts  []hopHostDTO `json:"hosts"`
	Probes []probeDTO   `json:"probes"`
}

// TraceStart запоминает цель.
func (j *JSON) TraceStart(host string, ip netip.Addr, _ int) { j.traceHost, j.traceIP = host, ip }

// TraceHop накапливает прыжок.
func (j *JSON) TraceHop(h domain.TraceHop) {
	d := hopDTO{TTL: h.TTL, Hosts: []hopHostDTO{}}
	for _, hh := range h.Hosts {
		d.Hosts = append(d.Hosts, hopHostDTO{hh.Addr, hh.Name})
	}
	for _, p := range h.Probes {
		pd := probeDTO{Status: p.Status, RTT: millis(p.RTT)}
		if p.From.IsValid() {
			pd.From = p.From.String()
		}
		d.Probes = append(d.Probes, pd)
	}
	j.hops = append(j.hops, d)
}

// TraceDone выводит всё одним документом.
func (j *JSON) TraceDone(reached bool) {
	j.write(struct {
		Host    string     `json:"host"`
		IP      netip.Addr `json:"ip"`
		Reached bool       `json:"reached"`
		Hops    []hopDTO   `json:"hops"`
	}{j.traceHost, j.traceIP, reached, j.hops})
}

// ---------- сведения о системе ----------

type routeDTO struct {
	Destination netip.Prefix `json:"destination"`
	Gateway     string       `json:"gateway,omitempty"` // пусто — сеть подключена напрямую
	Interface   string       `json:"interface"`
	IfAddr      string       `json:"interface_addr,omitempty"`
	Metric      int          `json:"metric"`
}

func toRouteDTO(r domain.Route) routeDTO {
	d := routeDTO{Destination: r.Destination, Interface: r.Interface, Metric: r.Metric}
	if !r.OnLink() {
		d.Gateway = r.Gateway.String()
	}
	if r.IfAddr.IsValid() {
		d.IfAddr = r.IfAddr.String()
	}
	return d
}

// Routes выводит таблицу маршрутизации или выбранный маршрут.
func (j *JSON) Routes(routes []domain.Route, lookup *domain.RouteLookup) {
	if lookup != nil {
		out := struct {
			Host  string     `json:"host"`
			IP    netip.Addr `json:"ip"`
			Found bool       `json:"found"`
			Route *routeDTO  `json:"route,omitempty"`
		}{Host: lookup.Host, IP: lookup.IP, Found: lookup.Found}
		if lookup.Found {
			d := toRouteDTO(lookup.Route)
			out.Route = &d
		}
		j.write(out)
		return
	}
	out := make([]routeDTO, 0, len(routes))
	for _, r := range routes {
		out = append(out, toRouteDTO(r))
	}
	j.write(out)
}

// Neighbors выводит ARP-таблицу.
func (j *JSON) Neighbors(nb []domain.Neighbor) {
	type dto struct {
		IP        netip.Addr `json:"ip"`
		MAC       string     `json:"mac,omitempty"`
		State     string     `json:"state"`
		Interface string     `json:"interface"`
	}
	out := make([]dto, 0, len(nb))
	for _, n := range nb {
		out = append(out, dto{n.IP, n.MAC.String(), n.State, n.Interface})
	}
	j.write(out)
}

// Interfaces выводит список интерфейсов.
func (j *JSON) Interfaces(ifs []domain.NetInterface) {
	type dto struct {
		Index int            `json:"index"`
		Name  string         `json:"name"`
		MAC   string         `json:"mac,omitempty"`
		MTU   int            `json:"mtu"`
		Up    bool           `json:"up"`
		Flags []string       `json:"flags"`
		Addrs []netip.Prefix `json:"addrs"`
	}
	out := make([]dto, 0, len(ifs))
	for _, i := range ifs {
		out = append(out, dto{i.Index, i.Name, i.MAC.String(), i.MTU, i.Up, i.Flags, i.Addrs})
	}
	j.write(out)
}

// DNS выводит результат DNS-запросов.
func (j *JSON) DNS(r domain.DNSReport) {
	type mx struct {
		Host string `json:"host"`
		Pref uint16 `json:"pref"`
	}
	mxs := make([]mx, 0, len(r.MX))
	for _, m := range r.MX {
		mxs = append(mxs, mx{m.Host, m.Pref})
	}
	j.write(struct {
		Query     string            `json:"query"`
		Server    string            `json:"server,omitempty"`
		Addrs     []netip.Addr      `json:"addrs,omitempty"`
		CNAME     string            `json:"cname,omitempty"`
		MX        []mx              `json:"mx,omitempty"`
		NS        []string          `json:"ns,omitempty"`
		TXT       []string          `json:"txt,omitempty"`
		PTR       []string          `json:"ptr,omitempty"`
		Errors    map[string]string `json:"errors,omitempty"`
		ElapsedMS millis            `json:"elapsed_ms"`
	}{r.Query, r.Server, r.Addrs, r.CNAME, mxs, r.NS, r.TXT, r.PTR, r.Errors, millis(r.Elapsed)})
}
