package fw

import (
	"juniper/internal/screenos"
)

// DeviceData is the full set of objects read from a device for the device page
// and snapshots. It is JSON-serialized into the snapshots table.
type DeviceData struct {
	System        string                  `json:"system"`
	Interfaces    []screenos.Interface    `json:"interfaces"`
	Addresses     []screenos.Address      `json:"addresses"`
	AddressGroups []screenos.AddressGroup `json:"address_groups,omitempty"`
	Policies      []screenos.Policy       `json:"policies"`
	Services      []screenos.Service      `json:"services"`
	ServiceGroups []screenos.ServiceGroup `json:"service_groups,omitempty"`
	Routes        string                  `json:"routes"`
	Admins        string                  `json:"admins"`
}

// ReadAll reads every object from a device in one session.
func (o *Ops) ReadAll(host string) (*DeviceData, error) {
	e := o.reg.Get(host)
	if e == nil {
		return nil, verr("not loaded: %s", host)
	}
	fw, err := screenos.Open(host, e.User, e.Password, 22)
	if err != nil {
		return nil, err
	}
	defer fw.Close()
	d := &DeviceData{}
	if d.System, err = fw.System(); err != nil {
		return nil, err
	}
	if d.Interfaces, err = fw.Interfaces(); err != nil {
		return nil, err
	}
	if d.Addresses, err = fw.Addresses(); err != nil {
		return nil, err
	}
	if d.Policies, err = fw.Policies(); err != nil {
		return nil, err
	}
	if d.Services, err = fw.Services(); err != nil {
		return nil, err
	}
	if cfg, cerr := fw.Config(); cerr == nil {
		d.AddressGroups = screenos.ParseAddressGroupsFromConfig(cfg)
		d.ServiceGroups = screenos.ParseServiceGroupsFromConfig(cfg)
		customSvcs := screenos.ParseCustomServiceNamesFromConfig(cfg)
		for i := range d.Services {
			if customSvcs[d.Services[i].Name] {
				d.Services[i].Custom = true
			}
		}
	}
	if d.Routes, err = fw.Routes(); err != nil {
		return nil, err
	}
	if d.Admins, err = fw.Admins(); err != nil {
		return nil, err
	}
	return d, nil
}

// RefreshResult reports whether a fetch happened and why not.
type RefreshResult struct {
	Reach    Reach
	Snapshot *Snapshot
	Refused  string // non-empty if the fetch was refused
}

// RefreshDevice polls a device (ping, telnet, ssh) and reads its objects only if
// it is reachable and SSH is open (ReadAll connects over SSH, not telnet), and
// stores every poll. Mirrors fw_device.refresh.
func (o *Ops) RefreshDevice(mon *Monitor, host string) (RefreshResult, error) {
	reach := mon.CheckHost(host)
	sshOpen := reach.SSH != nil && *reach.SSH
	if !reach.Ping || !sshOpen {
		reason := "ssh port (22) closed"
		if !reach.Ping {
			reason = "no ping reply"
		}
		if o.db != nil {
			o.db.SaveSnapshot(host, &reach.Ping, reach.SSH, reach.Telnet, false, "not fetched: "+reason, nil)
		}
		return RefreshResult{Reach: reach, Refused: "not fetched: " + reason}, nil
	}
	data, err := o.ReadAll(host)
	if err != nil {
		if o.db != nil {
			o.db.SaveSnapshot(host, &reach.Ping, reach.SSH, reach.Telnet, false, truncate(err.Error(), 300), nil)
		}
		return RefreshResult{Reach: reach}, err
	}
	if o.db != nil {
		o.db.SaveSnapshot(host, &reach.Ping, reach.SSH, reach.Telnet, true, "", data)
	}
	var snap *Snapshot
	if o.db != nil {
		snap = o.db.LatestSnapshot(host)
	}
	return RefreshResult{Reach: reach, Snapshot: snap}, nil
}

// ReadView reads interfaces, addresses and policies for the Visualize page.
func (o *Ops) ReadView(host string) (*DeviceData, error) {
	e := o.reg.Get(host)
	if e == nil {
		return nil, verr("not loaded")
	}
	fw, err := screenos.Open(host, e.User, e.Password, 22)
	if err != nil {
		return nil, err
	}
	defer fw.Close()
	d := &DeviceData{}
	d.Interfaces, _ = fw.Interfaces()
	d.Addresses, _ = fw.Addresses()
	d.Policies, _ = fw.Policies()
	return d, nil
}

// ReadFind reads policies, services and addresses for the Find page.
func (o *Ops) ReadFind(host string) ([]screenos.Policy, []screenos.Service, []screenos.Address, error) {
	e := o.reg.Get(host)
	if e == nil {
		return nil, nil, nil, verr("not loaded: %s", host)
	}
	fw, err := screenos.Open(host, e.User, e.Password, 22)
	if err != nil {
		return nil, nil, nil, err
	}
	defer fw.Close()
	pols, err := fw.Policies()
	if err != nil {
		return nil, nil, nil, err
	}
	svcs, _ := fw.Services()
	addrs, _ := fw.Addresses()
	return pols, svcs, addrs, nil
}
