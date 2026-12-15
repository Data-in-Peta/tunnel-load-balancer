// Organization: Data in Peta
// Author: Arpana Shrivastva

package server

import (
	"fmt"
	"net/http"

	"github.com/Data-in-Peta/tunnel-load-balancer/common/fastpath"
)

// Fast path (DPDK/VPP) settings: Settings > Fast path. The server only saves
// the choice in data_dir/fastpath/; the root helper of the fast-path package
// applies it (see common/fastpath).

func (s *Server) fastpathDir() string { return fastpath.DataDir(s.cfg.DataDir) }

func (s *Server) apiGetFastpath(w http.ResponseWriter, r *http.Request) (any, error) {
	return fastpath.GetView(s.fastpathDir()), nil
}

func (s *Server) apiPutFastpath(w http.ResponseWriter, r *http.Request) (any, error) {
	var v fastpath.Settings
	if err := decode(r, &v); err != nil {
		return nil, err
	}
	if !fastpath.Installed() && v.Enabled {
		return nil, badRequest("the fast-path package is not installed on this host (tlb-fastpath bundle)")
	}
	saved, err := fastpath.Save(s.fastpathDir(), v, fastpath.Inventory(fastpath.ReadStatus()), "server:"+actor(r))
	if err != nil {
		return nil, badRequest("%v", err)
	}
	s.auditReq(r, "settings.fastpath", "system", "", fmt.Sprintf("enabled=%t pci=%s if=%s address=%s gateway=%s workers=%d rx_queues=%d cpu=%s",
		saved.Enabled, saved.PCI, saved.Interface, saved.Address, saved.Gateway, saved.Workers, saved.RxQueues, saved.CPUMode))
	s.log.Info("fast-path settings saved", "enabled", saved.Enabled, "pci", saved.PCI, "request", saved.RequestID)
	return fastpath.GetView(s.fastpathDir()), nil
}
