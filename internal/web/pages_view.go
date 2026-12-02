package web

import (
	"fmt"
	"math"
	"strings"
	"time"

	"juniper/internal/fw"
	"juniper/internal/screenos"
)

// zonesOf returns zones from interfaces, addresses and policies, stable order.
func zonesOf(d *fw.DeviceData) []string {
	var names []string
	for _, i := range d.Interfaces {
		names = append(names, i.Zone)
	}
	for _, a := range d.Addresses {
		names = append(names, a.Zone)
	}
	for _, p := range d.Policies {
		names = append(names, p.From, p.To)
	}
	var seen []string
	in := map[string]bool{}
	for _, n := range names {
		if n != "" && !in[n] {
			in[n] = true
			seen = append(seen, n)
		}
	}
	return seen
}

func attrEsc(s string) string {
	return strings.ReplaceAll(esc(s), "'", "&#39;")
}

func polOpen(p screenos.Policy) string {
	text := fmt.Sprintf("%d %s %s %s %s %s %s %s", p.ID, p.From, p.To, p.SrcText(), p.DstText(), p.ServiceText(), p.Action, p.State)
	return fmt.Sprintf("<g class=pol data-action='%s' data-zones='%s %s' data-text='%s'>",
		attrEsc(strings.ToLower(p.Action)), attrEsc(p.From), attrEsc(p.To), attrEsc(strings.ToLower(text)))
}

// diagram renders the inline-SVG zone diagram.
func diagram(d *fw.DeviceData) string {
	zones := zonesOf(d)
	if len(zones) == 0 {
		return "<p class=muted>No zones found.</p>"
	}
	const w, h, r = 760.0, 420.0, 150.0
	cx, cy := w/2, h/2+10
	pos := map[string][2]float64{}
	for i, z := range zones {
		ang := -math.Pi/2 + 2*math.Pi*float64(i)/float64(len(zones))
		pos[z] = [2]float64{cx + r*math.Cos(ang), cy + r*math.Sin(ang)}
	}
	var out strings.Builder
	out.WriteString(fmt.Sprintf("<svg id=zoomsvg viewBox='0 0 %.0f %.0f' width='100%%' role='img' aria-label='zone diagram' "+
		"style='max-width:820px;background:#fff;border:1px solid #e5e7eb;border-radius:8px'><defs>", w, h))
	for _, m := range [][2]string{{"#16a34a", "ok"}, {"#dc2626", "bad"}, {"#6b7280", "other"}} {
		out.WriteString(fmt.Sprintf("<marker id='m%s' viewBox='0 0 10 10' refX='9' refY='5' markerWidth='7' markerHeight='7' "+
			"orient='auto-start-reverse'><path d='M0,0 L10,5 L0,10 z' fill='%s'/></marker>", m[1], m[0]))
	}
	out.WriteString("</defs>")
	colour := map[string]string{"ok": "#16a34a", "bad": "#dc2626", "other": "#6b7280"}
	for idx, p := range d.Policies {
		a, aok := pos[p.From]
		b, bok := pos[p.To]
		if !aok || !bok {
			continue
		}
		out.WriteString(polOpen(p))
		act := strings.ToLower(p.Action)
		kind := "other"
		if act == "permit" {
			kind = "ok"
		} else if act == "deny" || act == "reject" {
			kind = "bad"
		}
		col := colour[kind]
		off := 28.0 + 14.0*float64(idx%4)
		mx, my := (a[0]+b[0])/2, (a[1]+b[1])/2
		dx, dy := b[0]-a[0], b[1]-a[1]
		length := math.Hypot(dx, dy)
		if length == 0 {
			length = 1
		}
		nx, ny := -dy/length, dx/length
		cxp, cyp := mx+nx*off, my+ny*off
		label := esc(fmt.Sprintf("#%d %s > %s %s %s", p.ID, p.SrcText(), p.DstText(), p.ServiceText(), p.Action))
		if a == b {
			out.WriteString(fmt.Sprintf("<path d='M%.0f,%.0f C%.0f,%.0f %.0f,%.0f %.0f,%.0f' fill=none stroke='%s' stroke-width=2 marker-end='url(#m%s)'/>",
				a[0], a[1]-30, a[0]+60, a[1]-80, a[0]-60, a[1]-80, a[0], a[1]-30, col, kind))
		} else {
			out.WriteString(fmt.Sprintf("<path d='M%.0f,%.0f Q%.0f,%.0f %.0f,%.0f' fill=none stroke='%s' stroke-width=2 marker-end='url(#m%s)'><title>%s</title></path>",
				a[0], a[1], cxp, cyp, b[0], b[1], col, kind, label))
		}
		out.WriteString(fmt.Sprintf("<text x='%.0f' y='%.0f' font-size=11 text-anchor=middle fill='#14171c'>%s</text></g>", cxp, cyp, label))
	}
	for _, z := range zones {
		p := pos[z]
		out.WriteString(fmt.Sprintf("<rect x='%.0f' y='%.0f' width=120 height=36 rx=8 fill='#f6f7f9' stroke='#14171c'/>"+
			"<text x='%.0f' y='%.0f' font-size=13 font-weight=600 text-anchor=middle>%s</text>",
			p[0]-60, p[1]-18, p[0], p[1]+5, esc(z)))
	}
	out.WriteString("</svg>")
	return out.String()
}

func policyTable(d *fw.DeviceData) string {
	if len(d.Policies) == 0 {
		return "<p class=muted>No policies.</p>"
	}
	var rows strings.Builder
	for _, p := range d.Policies {
		col := "#dc2626"
		if strings.ToLower(p.Action) == "permit" {
			col = "#16a34a"
		}
		text := fmt.Sprintf("%d %s %s %s %s %s %s %s", p.ID, p.From, p.To, p.SrcText(), p.DstText(), p.ServiceText(), p.Action, p.State)
		rows.WriteString(fmt.Sprintf(
			"<tr class=pol data-action='%s' data-zones='%s %s' data-text='%s'><td>%d</td><td>%s</td><td>%s</td>"+
				"<td>%s</td><td>%s</td><td>%s</td><td style='color:%s'>%s</td><td>%s</td></tr>",
			attrEsc(strings.ToLower(p.Action)), attrEsc(p.From), attrEsc(p.To), attrEsc(strings.ToLower(text)),
			p.ID, esc(p.From), esc(p.To), esc(p.SrcText()), esc(p.DstText()), esc(p.ServiceText()), col, esc(p.Action), esc(p.State)))
	}
	return "<table><thead><tr><th>ID</th><th>From</th><th>To</th><th>Source</th><th>Destination</th>" +
		"<th>Service</th><th>Action</th><th>State</th></tr></thead><tbody>" + rows.String() + "</tbody></table>"
}

func addressTable(d *fw.DeviceData) string {
	if len(d.Addresses) == 0 {
		return "<p class=muted>No addresses.</p>"
	}
	var rows strings.Builder
	for _, a := range d.Addresses {
		rows.WriteString(fmt.Sprintf("<tr><td>%s</td><td>%s</td><td>%s</td><td>%s</td></tr>",
			esc(a.Zone), esc(a.Name), esc(a.Address), esc(a.Comment)))
	}
	return "<table><thead><tr><th>Zone</th><th>Name</th><th>Address</th><th>Comment</th></tr></thead>" +
		"<tbody>" + rows.String() + "</tbody></table>"
}

// auditSection renders the duplicate/overlap card for the Visualize page.
func auditSection(host string, pols []screenos.Policy) string {
	res := fw.AuditPolicies(host, pols)
	head := "<section class=card><header><h2>Duplicate and overlapping policies</h2></header><div class=body>"
	var b strings.Builder
	b.WriteString(head)
	if len(res.Duplicates) == 0 {
		b.WriteString("<p>No exact duplicates.</p>")
	} else {
		b.WriteString("<p>Exact duplicates (keep the lowest ID, remove the rest):</p><ul>")
		for _, g := range res.Duplicates {
			var removed []string
			for _, p := range g[1:] {
				removed = append(removed, fmt.Sprintf("#%d", p.ID))
			}
			b.WriteString(fmt.Sprintf("<li>keep #%d, remove %s &mdash; %s %s &gt; %s %s %s</li>",
				g[0].ID, esc(strings.Join(removed, ", ")), esc(g[0].From), esc(g[0].SrcText()), esc(g[0].To), esc(g[0].DstText()), esc(g[0].Action)))
		}
		b.WriteString("</ul>")
		b.WriteString(fmt.Sprintf("<form method=post action=/policies/cleanup><input type=hidden name=host value='%s'>"+
			"<button class='btn primary' type=submit>Preview removal of %d policies</button></form>", esc(host), len(res.DeleteIDs)))
	}
	if len(res.Overlaps) > 0 {
		b.WriteString("<p class=muted>Overlapping (reported only, not changed):</p><ul>")
		for _, ov := range res.Overlaps {
			b.WriteString(fmt.Sprintf("<li>#%d (%s %s) is covered by #%d (%s %s)</li>",
				ov.Specific.ID, esc(ov.Specific.SrcText()), esc(ov.Specific.DstText()), ov.Covering.ID, esc(ov.Covering.SrcText()), esc(ov.Covering.DstText())))
		}
		b.WriteString("</ul>")
	}
	b.WriteString("</div></section>")
	return b.String()
}

// viewPage is the Visualize page (fw_view.page).
func (s *Server) viewPage(host string, hosts []string) string {
	var picker strings.Builder
	picker.WriteString("<form method=get action=/view><select name=host onchange='this.form.requestSubmit()'>")
	picker.WriteString("<option value=''>choose a firewall</option>")
	for _, h := range hosts {
		sel := ""
		if h == host {
			sel = "selected"
		}
		picker.WriteString(fmt.Sprintf("<option value='%s' %s>%s</option>", esc(h), sel, esc(h)))
	}
	picker.WriteString("</select> <noscript><button type=submit>Show</button></noscript></form>")
	body := ""
	if host != "" {
		t0 := time.Now()
		data, err := s.ops.ReadView(host)
		if err != nil {
			body = "<section class=card><div class=body><p style='color:#b00'>" + esc(host) + ": " + esc(err.Error()) + "</p></div></section>"
		} else {
			var zopts strings.Builder
			for _, z := range zonesOf(data) {
				zopts.WriteString("<option value='" + attrEsc(z) + "'>" + esc(z) + "</option>")
			}
			filters := "<div class=filters>" +
				"<label>Action <select id=f-action><option value=''>all</option><option value=permit>permit</option>" +
				"<option value=deny>deny</option><option value=reject>reject</option></select></label> " +
				"<label>Zone <select id=f-zone><option value=''>all</option>" + zopts.String() + "</select></label> " +
				"<label>Search <input id=f-text type=search placeholder='address, service, id'></label> " +
				"<span id=f-count class=muted></span></div>"
			zoom := "<div class=zoombar><button type=button id=z-in>+</button> " +
				"<button type=button id=z-out>&minus;</button> <button type=button id=z-reset>reset</button> " +
				"<span class=muted>wheel to zoom, drag to pan</span></div>"
			body = fmt.Sprintf(
				"<section class=card><header><h2>Zones and policies: %s</h2></header><div class=body>%s%s"+
					"<div id=diagram-wrap class=diagram>%s</div>"+
					"<p class=muted>Read in %.1f s. Green arrows permit, red deny or reject.</p></div></section>"+
					"<section class=card><header><h2>Policies</h2></header><div class=body>%s</div></section>"+
					"<section class=card><header><h2>Addresses</h2></header><div class=body>%s</div></section>%s",
				esc(host), filters, zoom, diagram(data), time.Since(t0).Seconds(),
				policyTable(data), addressTable(data), auditSection(host, data.Policies))
		}
	}
	return s.shell("visualize", "<section class=card>"+picker.String()+"</section>"+body+viewScript, "view", "", "")
}

const viewScript = `<script>
(function(){
  var action=document.getElementById('f-action'), zone=document.getElementById('f-zone'),
      text=document.getElementById('f-text'), count=document.getElementById('f-count');
  function apply(){
    var a=action?action.value:'', z=zone?zone.value:'', t=text?text.value.toLowerCase():'', shown=0, total=0;
    document.querySelectorAll('tr.pol, g.pol').forEach(function(el){
      total++;
      var ok=(!a||el.dataset.action===a)&&(!z||el.dataset.zones.split(' ').indexOf(z)>-1)&&(!t||el.dataset.text.indexOf(t)>-1);
      el.classList.toggle('hidden',!ok); if(ok&&el.tagName==='TR') shown++;
    });
    if(count) count.textContent=shown+' of '+(total/2|0)+' policies shown';
  }
  [action,zone,text].forEach(function(el){ if(el) el.addEventListener('input',apply); });
  if(action) action.addEventListener('change',apply); if(zone) zone.addEventListener('change',apply);
  apply();
  var svg=document.getElementById('zoomsvg'); if(!svg) return;
  var vb=svg.viewBox.baseVal, base={x:vb.x,y:vb.y,w:vb.width,h:vb.height}, drag=null;
  function set(x,y,w,h){ vb.x=x; vb.y=y; vb.width=w; vb.height=h; }
  function zoom(f,cx,cy){
    var w=vb.width*f, h=vb.height*f;
    if(w<base.w*0.2||w>base.w*4) return;
    set(cx-(cx-vb.x)*f, cy-(cy-vb.y)*f, w, h);
  }
  function center(){ return {x:vb.x+vb.width/2, y:vb.y+vb.height/2}; }
  document.getElementById('z-in').onclick=function(){ var c=center(); zoom(0.8,c.x,c.y); };
  document.getElementById('z-out').onclick=function(){ var c=center(); zoom(1.25,c.x,c.y); };
  document.getElementById('z-reset').onclick=function(){ set(base.x,base.y,base.w,base.h); };
  svg.addEventListener('wheel',function(e){ e.preventDefault();
    var p=svg.createSVGPoint(); p.x=e.clientX; p.y=e.clientY;
    var m=p.matrixTransform(svg.getScreenCTM().inverse());
    zoom(e.deltaY>0?1.1:0.9,m.x,m.y); },{passive:false});
  svg.addEventListener('mousedown',function(e){ drag={x:e.clientX,y:e.clientY,vx:vb.x,vy:vb.y}; });
  window.addEventListener('mouseup',function(){ drag=null; }, {signal: page.signal()});
  window.addEventListener('mousemove',function(e){ if(!drag) return;
    var k=vb.width/svg.getBoundingClientRect().width;
    vb.x=drag.vx-(e.clientX-drag.x)*k; vb.y=drag.vy-(e.clientY-drag.y)*k; }, {signal: page.signal()});
})();
</script>`
