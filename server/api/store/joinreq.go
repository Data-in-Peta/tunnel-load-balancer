// Organization: Data in Peta
// Author: Arpana Shrivastva

package store

import (
	"database/sql"
	"errors"
	"time"

	"github.com/Data-in-Peta/tunnel-load-balancer/common/proto"
)

// JoinRequest is an agent asking to join without an enrollment token. The
// agent sent a certificate request; an administrator approves (the server
// signs it and the agent collects the certificate) or rejects it.
type JoinRequest struct {
	ID        string `json:"id"`
	KeyPin    string `json:"key_pin"` // SPKI pin of the agent's key
	CSR       string `json:"-"`
	Code      string `json:"code"` // pairing code, shown at the agent too
	Hostname  string `json:"hostname"`
	OS        string `json:"os"`
	Arch      string `json:"arch"`
	Peer      string `json:"peer"`
	Status    string `json:"status"` // pending | approved | rejected
	ClientID  string `json:"client_id,omitempty"`
	Cert      string `json:"-"`
	Detail    string `json:"detail,omitempty"`
	DecidedBy string `json:"decided_by,omitempty"`
	DecidedAt int64  `json:"decided_at,omitempty"`
	CreatedAt int64  `json:"created_at"`
	SeenAt    int64  `json:"seen_at"` // the agent's last check
}

const joinCols = `id,key_pin,csr,code,hostname,os,arch,peer,status,client_id,cert,detail,decided_by,decided_at,created_at,seen_at`

func scanJoin(r interface{ Scan(...any) error }) (*JoinRequest, error) {
	var j JoinRequest
	err := r.Scan(&j.ID, &j.KeyPin, &j.CSR, &j.Code, &j.Hostname, &j.OS, &j.Arch, &j.Peer, &j.Status,
		&j.ClientID, &j.Cert, &j.Detail, &j.DecidedBy, &j.DecidedAt, &j.CreatedAt, &j.SeenAt)
	return &j, err
}

// Join requests are dropped after this long: pending ones the agent stopped
// asking about, and decided ones (the agent has had time to collect).
const joinKeep = 7 * 24 * time.Hour

func (s *Store) pruneJoins() {
	s.db.Exec(`DELETE FROM join_requests WHERE seen_at < ? OR (status <> 'pending' AND decided_at < ?)`,
		time.Now().Add(-joinKeep).Unix(), time.Now().Add(-joinKeep).Unix())
}

// UpsertJoinRequest records a request (or refreshes the one for the same key)
// and returns it; created is true for a new one. maxPending/maxPerPeer bound
// unapproved requests.
func (s *Store) UpsertJoinRequest(j *JoinRequest, maxPending, maxPerPeer int) (_ *JoinRequest, created bool, _ error) {
	s.pruneJoins()
	if old, err := scanJoin(s.db.QueryRow(`SELECT `+joinCols+` FROM join_requests WHERE key_pin=?`, j.KeyPin)); err == nil {
		s.db.Exec(`UPDATE join_requests SET seen_at=?, peer=? WHERE id=?`, now(), j.Peer, old.ID)
		old.Peer, old.SeenAt = j.Peer, now()
		return old, false, nil
	} else if !errors.Is(err, sql.ErrNoRows) {
		return nil, false, err
	}
	var total, fromPeer int
	s.db.QueryRow(`SELECT COUNT(*) FROM join_requests WHERE status='pending'`).Scan(&total)
	s.db.QueryRow(`SELECT COUNT(*) FROM join_requests WHERE status='pending' AND peer=?`, j.Peer).Scan(&fromPeer)
	if total >= maxPending {
		return nil, false, errors.New(proto.JoinBusy + ": too many agents are waiting for approval; the agent asks again later")
	}
	if fromPeer >= maxPerPeer {
		return nil, false, errors.New(proto.JoinBusy + ": too many requests from this address are waiting for approval; the agent asks again later")
	}
	j.ID, j.Status, j.CreatedAt, j.SeenAt = NewID("jr_"), "pending", now(), now()
	_, err := s.db.Exec(`INSERT INTO join_requests(id,key_pin,csr,code,hostname,os,arch,peer,status,created_at,seen_at)
		VALUES(?,?,?,?,?,?,?,?,?,?,?)`, j.ID, j.KeyPin, j.CSR, j.Code, j.Hostname, j.OS, j.Arch, j.Peer, j.Status, j.CreatedAt, j.SeenAt)
	return j, err == nil, err
}

// GetJoinRequest finds a request by ID.
func (s *Store) GetJoinRequest(id string) (*JoinRequest, error) {
	j, err := scanJoin(s.db.QueryRow(`SELECT `+joinCols+` FROM join_requests WHERE id=?`, id))
	if err != nil {
		return nil, notFound(err)
	}
	return j, nil
}

// TouchJoinRequest notes that the agent checked again.
func (s *Store) TouchJoinRequest(id, peer string) {
	s.db.Exec(`UPDATE join_requests SET seen_at=?, peer=? WHERE id=?`, now(), peer, id)
}

// ListJoinRequests returns requests, newest first ("" = every status).
func (s *Store) ListJoinRequests(status string) ([]*JoinRequest, error) {
	s.pruneJoins()
	rows, err := s.db.Query(`SELECT `+joinCols+` FROM join_requests WHERE ?='' OR status=? ORDER BY created_at DESC`, status, status)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*JoinRequest{}
	for rows.Next() {
		j, err := scanJoin(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, j)
	}
	return out, rows.Err()
}

// DecideJoinRequest approves (with the signed certificate) or rejects a
// pending request; it fails when the request was decided already.
func (s *Store) DecideJoinRequest(id, status, clientID, cert, detail, by string) error {
	r, err := s.db.Exec(`UPDATE join_requests SET status=?, client_id=?, cert=?, detail=?, decided_by=?, decided_at=?
		WHERE id=? AND status='pending'`, status, clientID, cert, detail, by, now(), id)
	if err != nil {
		return err
	}
	if n, _ := r.RowsAffected(); n == 0 {
		return errors.New("request is not waiting for approval")
	}
	return nil
}

// DeleteJoinRequest forgets a request.
func (s *Store) DeleteJoinRequest(id string) error {
	r, err := s.db.Exec(`DELETE FROM join_requests WHERE id=?`, id)
	if err != nil {
		return err
	}
	if n, _ := r.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}
