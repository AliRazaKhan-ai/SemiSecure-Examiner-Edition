package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/hyperledger/fabric-chaincode-go/v2/pkg/cid"
	"github.com/hyperledger/fabric-chaincode-go/v2/shim"
	"github.com/hyperledger/fabric-contract-api-go/v2/contractapi"
	"google.golang.org/protobuf/types/known/timestamppb"
)

// In-memory stub: contract execution only, not peer endorsement or PDC distribution.
type memoryStub struct {
	shim.ChaincodeStubInterface
	state          map[string][]byte
	private        map[string][]byte
	transient      map[string][]byte
	transientError error
	writes         int
	historyError   error
	closeError     error
	historyQueries int
}

func (s *memoryStub) GetState(k string) ([]byte, error) { return s.state[k], nil }
func (s *memoryStub) PutState(k string, v []byte) error { s.state[k] = v; s.writes++; return nil }
func (s *memoryStub) CreateCompositeKey(k string, a []string) (string, error) {
	return k + "/" + strings.Join(a, "/"), nil
}
func (s *memoryStub) GetTransient() (map[string][]byte, error) { return s.transient, s.transientError }
func (s *memoryStub) PutPrivateData(c, k string, v []byte) error {
	s.private[c+"/"+k] = v
	s.writes++
	return nil
}
func (s *memoryStub) GetPrivateData(c, k string) ([]byte, error) { return s.private[c+"/"+k], nil }
func (s *memoryStub) GetTxID() string                            { return "test-tx" }
func (s *memoryStub) GetTxTimestamp() (*timestamppb.Timestamp, error) {
	return timestamppb.New(timestamppb.Now().AsTime()), nil
}

type custodyIterator struct {
	shim.StateQueryIteratorInterface
	present    bool
	closeError error
}

func (i *custodyIterator) HasNext() bool { return i.present }
func (i *custodyIterator) Close() error  { return i.closeError }
func (s *memoryStub) GetStateByPartialCompositeKey(kind string, attrs []string) (shim.StateQueryIteratorInterface, error) {
	s.historyQueries++
	if s.historyError != nil {
		return nil, s.historyError
	}
	prefix := kind + "/" + strings.Join(attrs, "/") + "/"
	present := false
	for key := range s.state {
		if strings.HasPrefix(key, prefix) {
			present = true
		}
	}
	return &custodyIterator{present: present, closeError: s.closeError}, nil
}

type identity struct {
	cid.ClientIdentity
	msp, id string
	roles   map[string]string
}

func (i *identity) GetMSPID() (string, error) { return i.msp, nil }
func (i *identity) GetID() (string, error)    { return i.id, nil }
func (i *identity) GetAttributeValue(n string) (string, bool, error) {
	v, ok := i.roles[n]
	return v, ok, nil
}
func hash(data []byte) string { d := sha256.Sum256(data); return hex.EncodeToString(d[:]) }
func fixture() (*ProvenanceContract, *contractapi.TransactionContext, *memoryStub, *identity, string) {
	stub := &memoryStub{state: map[string][]byte{}, private: map[string][]byte{}, transient: map[string][]byte{}}
	id := &identity{msp: "Org1MSP", id: "alice", roles: map[string]string{"semisecure.writer": "true", "semisecure.anchor": "true", "semisecure.revoker": "true"}}
	ctx := new(contractapi.TransactionContext)
	ctx.SetStub(stub)
	ctx.SetClientIdentity(id)
	private := []byte(`{"schema_version":"2.0","scan_id":"scan","chip_id":"chip","nonce":"` + strings.Repeat("a", 64) + `","provenance":{"scan_id":"scan","chip_id":"chip","events":[{"supplier":"CONFIDENTIAL"}]},"supplemental":null}`)
	stub.transient["sensitiveRecord"] = private
	shared, _ := json.Marshal(SharedRecord{"2.0", "scan", "chip", hash(private)})
	return new(ProvenanceContract), ctx, stub, id, string(shared)
}
func submit(c *ProvenanceContract, ctx *contractapi.TransactionContext, shared string) error {
	return c.RecordProvenance(ctx, "scan", "chip", hash([]byte(shared)), shared)
}
func mustRecord(t *testing.T, c *ProvenanceContract, ctx *contractapi.TransactionContext, s string) {
	t.Helper()
	if err := submit(c, ctx, s); err != nil {
		t.Fatal(err)
	}
}

func TestPrivateBoundaryAndHashReadback(t *testing.T) {
	c, ctx, stub, _, shared := fixture()
	mustRecord(t, c, ctx, shared)
	for _, value := range stub.state {
		if strings.Contains(string(value), "CONFIDENTIAL") {
			t.Fatal("private data leaked")
		}
	}
	record, err := c.GetProvenance(ctx, "scan")
	if err != nil || record.OwnerID != "alice" || record.PrivateDataHash == "" {
		t.Fatal(record, err)
	}
	private, err := c.GetSensitiveEvidence(ctx, "scan")
	if err != nil || !strings.Contains(private, "CONFIDENTIAL") {
		t.Fatal(private, err)
	}
	stub.private["collectionSensitiveEvidence/sensitive/scan"] = []byte("tampered")
	if _, err := c.GetSensitiveEvidence(ctx, "scan"); err == nil {
		t.Fatal("tamper accepted")
	}
}

func TestInvalidSubmissionsWriteNothing(t *testing.T) {
	cases := []string{"no-role", "wrong-role-value", "outsider", "no-id", "missing-private", "tampered-private", "transient-error", "extra-field", "duplicate-field", "case-alias", "wrong-chip", "wrong-schema", "private-wrong-chip", "private-wrong-schema", "private-bad-nonce", "wrong-record-hash"}
	for _, name := range cases {
		t.Run(name, func(t *testing.T) {
			c, ctx, s, id, shared := fixture()
			switch name {
			case "no-role":
				delete(id.roles, "semisecure.writer")
			case "wrong-role-value":
				id.roles["semisecure.writer"] = "TRUE"
			case "outsider":
				id.msp = "Org3MSP"
			case "no-id":
				id.id = ""
			case "missing-private":
				delete(s.transient, "sensitiveRecord")
			case "tampered-private":
				s.transient["sensitiveRecord"] = []byte("tampered")
			case "transient-error":
				s.transientError = fmt.Errorf("unavailable")
			case "extra-field":
				shared = strings.Replace(shared, "{", `{"events":["SECRET"],`, 1)
			case "duplicate-field":
				shared = strings.Replace(shared, "{", `{"chip_id":"SECRET",`, 1)
			case "case-alias":
				shared = strings.Replace(shared, "chip_id", "CHIP_ID", 1)
			case "wrong-chip":
				shared = strings.Replace(shared, `"chip"`, `"other"`, 1)
			case "wrong-schema":
				shared = strings.Replace(shared, "2.0", "1.0", 1)
			case "private-wrong-chip", "private-wrong-schema", "private-bad-nonce":
				before := s.transient["sensitiveRecord"]
				after := string(before)
				if name == "private-wrong-chip" {
					after = strings.ReplaceAll(after, `"chip"`, `"other"`)
				}
				if name == "private-wrong-schema" {
					after = strings.Replace(after, "2.0", "1.0", 1)
				}
				if name == "private-bad-nonce" {
					after = strings.Replace(after, strings.Repeat("a", 64), "short", 1)
				}
				s.transient["sensitiveRecord"] = []byte(after)
				shared = strings.Replace(shared, hash(before), hash([]byte(after)), 1)
			}
			var err error
			if name == "wrong-record-hash" {
				err = c.RecordProvenance(ctx, "scan", "chip", strings.Repeat("b", 64), shared)
			} else {
				err = submit(c, ctx, shared)
			}
			if err == nil || s.writes != 0 {
				t.Fatalf("accepted invalid submission: %v writes=%d", err, s.writes)
			}
		})
	}
}

func TestRolesOwnershipAndRevocation(t *testing.T) {
	for _, operation := range []string{"anchor", "revoker", "private"} {
		for _, denial := range []string{"other-owner", "other-msp", "no-role", "outsider"} {
			t.Run(operation+"/"+denial, func(t *testing.T) {
				c, ctx, s, id, shared := fixture()
				mustRecord(t, c, ctx, shared)
				before := s.writes
				switch denial {
				case "other-owner":
					id.id = "bob"
				case "other-msp":
					id.msp = "Org2MSP"
				case "no-role":
					delete(id.roles, "semisecure."+operation)
				case "outsider":
					id.msp = "Org3MSP"
				}
				if operation == "private" && denial == "no-role" {
					id.id = "bob"
				}
				var err error
				switch operation {
				case "anchor":
					err = c.AttachEthereumAnchor(ctx, "scan", strings.Repeat("a", 64), "0x"+strings.Repeat("b", 64))
				case "revoker":
					err = c.RevokeProvenance(ctx, "scan", strings.Repeat("c", 64))
				case "private":
					_, err = c.GetSensitiveEvidence(ctx, "scan")
				}
				if err == nil || s.writes != before {
					t.Fatalf("unauthorized operation: %v", err)
				}
			})
		}
	}
	c, ctx, s, id, shared := fixture()
	mustRecord(t, c, ctx, shared)
	id.id = "auditor"
	id.msp = "Org2MSP"
	id.roles["semisecure.auditor"] = "true"
	if _, err := c.GetSensitiveEvidence(ctx, "scan"); err != nil {
		t.Fatal(err)
	}
	id.id = "alice"
	id.msp = "Org1MSP"
	if err := c.AttachEthereumAnchor(ctx, "scan", strings.Repeat("a", 64), "bad"); err == nil {
		t.Fatal("bad transaction accepted")
	}
	if err := c.AttachEthereumAnchor(ctx, "scan", strings.Repeat("a", 64), "0x"+strings.Repeat("b", 64)); err != nil {
		t.Fatal(err)
	}
	if err := c.AttachEthereumAnchor(ctx, "scan", strings.Repeat("c", 64), "0x"+strings.Repeat("b", 64)); err == nil {
		t.Fatal("overwrite accepted")
	}
	if err := c.RevokeProvenance(ctx, "scan", strings.Repeat("c", 64)); err != nil {
		t.Fatal(err)
	}
	if err := c.AttachEthereumAnchor(ctx, "scan", strings.Repeat("a", 64), "0x"+strings.Repeat("b", 64)); err == nil {
		t.Fatal("revoked record anchored")
	}
	if s.writes == 0 {
		t.Fatal("no writes")
	}
}

func TestDuplicateCustodyAndLegacyFailClosed(t *testing.T) {
	c, ctx, s, id, shared := fixture()
	mustRecord(t, c, ctx, shared)
	before := s.writes
	if err := submit(c, ctx, shared); err == nil || s.writes != before {
		t.Fatal("duplicate accepted")
	}
	id.id = "bob"
	next := strings.ReplaceAll(shared, "scan", "scan2")
	old := s.transient["sensitiveRecord"]
	p := []byte(strings.ReplaceAll(string(old), "scan", "scan2"))
	// Replace only identifier values, not schema field names.
	next = strings.ReplaceAll(shared, `"scan"`, `"scan2"`)
	p = []byte(strings.ReplaceAll(string(old), `"scan"`, `"scan2"`))
	next = strings.Replace(next, hash(old), hash(p), 1)
	s.transient["sensitiveRecord"] = p
	if err := c.RecordProvenance(ctx, "scan2", "chip", hash([]byte(next)), next); err == nil || s.writes != before {
		t.Fatal("custody takeover accepted")
	}
	legacy, _ := json.Marshal(ProvenanceRecord{ScanID: "old", ChipID: "chip", RecordJSON: `{"events":["historic"]}`})
	s.state["provenance/old"] = legacy
	if _, err := c.GetProvenance(ctx, "old"); err != nil {
		t.Fatal("legacy read broken", err)
	}
	if err := c.RevokeProvenance(ctx, "old", strings.Repeat("a", 64)); err == nil {
		t.Fatal("ownerless mutation accepted")
	}
	if _, err := c.GetSensitiveEvidence(ctx, "old"); err == nil {
		t.Fatal("unbound legacy private accepted")
	}
}

func TestLegacyCustodyGuard(t *testing.T) {
	for _, mode := range []string{"legacy-history", "query-error", "close-error", "new-chip", "other-chip-history", "same-owner"} {
		t.Run(mode, func(t *testing.T) {
			c, ctx, stub, _, shared := fixture()
			legacy := []byte(`{"scan_id":"old","chip_id":"chip","record_json":"historic"}`)
			switch mode {
			case "legacy-history":
				stub.state["chipScan/chip/old"] = []byte("hash")
				stub.state["provenance/old"] = legacy
			case "query-error":
				stub.historyError = fmt.Errorf("query unavailable")
			case "close-error":
				stub.closeError = fmt.Errorf("close unavailable")
			case "other-chip-history":
				stub.state["chipScan/other/old"] = []byte("hash")
			case "same-owner":
				stub.state["chipOwner/chip"] = []byte(`["Org1MSP","alice"]`)
				stub.state["chipScan/chip/old"] = []byte("hash")
			}
			err := submit(c, ctx, shared)
			denied := mode == "legacy-history" || mode == "query-error" || mode == "close-error"
			if denied && (err == nil || stub.writes != 0) {
				t.Fatalf("unsafe legacy custody: err=%v writes=%d", err, stub.writes)
			}
			if !denied && err != nil {
				t.Fatal(err)
			}
			if mode == "legacy-history" {
				if string(stub.state["provenance/old"]) != string(legacy) {
					t.Fatal("legacy changed")
				}
				if _, err := c.GetProvenance(ctx, "old"); err != nil {
					t.Fatal(err)
				}
			}
			if mode == "same-owner" && stub.historyQueries != 0 {
				t.Fatal("unnecessary history query")
			}
		})
	}
}
