// Organization: Data in Peta
// Author: Arpana Shrivastva

package server

import (
	"net/http"

	"github.com/Data-in-Peta/tunnel-load-balancer/server/api/lb"
	"github.com/Data-in-Peta/tunnel-load-balancer/server/api/store"
)

// Default load-balancing algorithm for new services (Settings > Load
// balancing). ip-port-modulo unless the administrator picks another one;
// "apply" also switches every existing service.

const metaDefaultAlgorithm = "lb_default_algorithm"

// DefaultAlgorithm is the algorithm new services get.
func (s *Server) DefaultAlgorithm() string {
	if v, err := s.st.GetMeta(metaDefaultAlgorithm); err == nil && lb.Valid(v) {
		return v
	}
	return lb.IPPortModulo
}

// newService is store.DefaultService with the configured default algorithm.
func (s *Server) newService(name string) *store.Service {
	v := store.DefaultService(name)
	v.Algorithm = s.DefaultAlgorithm()
	return v
}

func (s *Server) lbSettingsView() (any, error) {
	svcs, err := s.st.ListServices()
	if err != nil {
		return nil, err
	}
	use := map[string]int{}
	for _, v := range svcs {
		use[v.Algorithm]++
	}
	return map[string]any{"default_algorithm": s.DefaultAlgorithm(), "builtin_default": lb.IPPortModulo,
		"algorithms": lb.Algorithms, "services_by_algorithm": use, "services": len(svcs)}, nil
}

func (s *Server) apiGetLBSettings(w http.ResponseWriter, r *http.Request) (any, error) {
	return s.lbSettingsView()
}

func (s *Server) apiPutLBSettings(w http.ResponseWriter, r *http.Request) (any, error) {
	var p struct {
		DefaultAlgorithm string `json:"default_algorithm"`
	}
	if err := decode(r, &p); err != nil {
		return nil, err
	}
	if !lb.Valid(p.DefaultAlgorithm) {
		return nil, badRequest("unknown algorithm %q", p.DefaultAlgorithm)
	}
	if err := s.st.SetMeta(metaDefaultAlgorithm, p.DefaultAlgorithm); err != nil {
		return nil, err
	}
	s.auditReq(r, "settings.lb_default", "system", "", "default algorithm "+p.DefaultAlgorithm)
	return s.lbSettingsView()
}

// apiApplyLBAlgorithm switches every existing service to one algorithm.
func (s *Server) apiApplyLBAlgorithm(w http.ResponseWriter, r *http.Request) (any, error) {
	var p struct {
		Algorithm string `json:"algorithm"`
	}
	if err := decode(r, &p); err != nil {
		return nil, err
	}
	if !lb.Valid(p.Algorithm) {
		return nil, badRequest("unknown algorithm %q", p.Algorithm)
	}
	svcs, err := s.st.ListServices()
	if err != nil {
		return nil, err
	}
	n := 0
	for _, v := range svcs {
		if v.Algorithm == p.Algorithm {
			continue
		}
		v.Algorithm = p.Algorithm
		if err := s.st.UpdateService(v); err != nil {
			return nil, err
		}
		n++
	}
	s.auditReq(r, "settings.lb_apply_all", "system", "", "algorithm "+p.Algorithm+" on every service")
	if err := s.Reload(); err != nil {
		return nil, err
	}
	out, err := s.lbSettingsView()
	if m, ok := out.(map[string]any); ok {
		m["changed"] = n
	}
	return out, err
}
