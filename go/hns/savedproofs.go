package hns

// The proofs of top-level names' records, saved so that the next run can
// resolve them without asking anyone (Config.SaveProofs). A saved proof is
// verified again when it's loaded, against the tree root it was saved with,
// and counts only once that root is one of the verified chain's: the file
// isn't trusted, any more than a peer is.

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"sort"
	"time"
)

const (
	// Proofs older than this aren't worth saving (maxServiceRootAge and a bit)
	saveProofsFor = 3 * 24 * time.Hour
	maxSaved      = 200
)

type savedProof struct {
	TLD   string `json:"tld"`
	Root  string `json:"root"`
	Proof []byte `json:"proof"`
	At    int64  `json:"at"`
}

// save writes the cache's proofs
func (o *onChain) save() {
	if o.saveFile == "" {
		return
	}
	o.saveMu.Lock()
	defer o.saveMu.Unlock()
	var list []savedProof
	o.mu.Lock()
	for tld, rec := range o.cache {
		if len(rec.proof) > 0 && (rec.Checked || rec.saved) && o.now().Sub(rec.fetched) < saveProofsFor {
			list = append(list, savedProof{tld, hex.EncodeToString(rec.Root), rec.proof, rec.fetched.Unix()})
		}
	}
	o.mu.Unlock()
	sort.Slice(list, func(i, j int) bool { return list[i].At > list[j].At })
	list = list[:min(len(list), maxSaved)]
	data, err := json.Marshal(list)
	if err == nil {
		if err = os.WriteFile(o.saveFile+".tmp", data, 0o600); err == nil {
			err = os.Rename(o.saveFile+".tmp", o.saveFile)
		}
	}
	if err != nil {
		o.logf("saving proofs: %v", err)
	}
}

// load reads the proofs the last run saved, dropping any that don't verify
func (o *onChain) load() {
	data, err := os.ReadFile(o.saveFile)
	if err != nil {
		return
	}
	var list []savedProof
	if json.Unmarshal(data, &list) != nil {
		return
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	for _, s := range list {
		at := time.Unix(s.At, 0)
		root, err := hex.DecodeString(s.Root)
		if err != nil || len(root) != urkelHashSize || at.After(o.now()) || o.now().Sub(at) > saveProofsFor {
			continue
		}
		proven, err := provenBy("the last run", root, nameKey(s.TLD), s.Proof)
		if err != nil {
			continue
		}
		rec, err := recordFrom(s.TLD, proven, "proof saved by the last run")
		if err != nil {
			continue
		}
		rec.fetched, rec.saved = at, true
		o.cache[s.TLD] = rec
	}
}
