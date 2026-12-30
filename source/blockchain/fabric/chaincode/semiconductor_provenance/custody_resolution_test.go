package main

import (
	"fmt"
	"github.com/hyperledger/fabric-contract-api-go/v2/metadata"
	"github.com/hyperledger/fabric-contract-api-go/v2/serializer"
	"reflect"
	"strings"
	"testing"
)

func TestResolveLegacyCustody(t *testing.T) {
	c, ctx, s, id, shared := fixture()
	legacy := []byte(`{"scan_id":"old","chip_id":"chip","record_json":"historic"}`)
	s.state["provenance/old"] = legacy
	s.state["chipScan/chip/old"] = []byte("hash")
	id.roles["semisecure.migration"] = "true"
	if err := c.ResolveLegacyCustody(ctx, "chip", "Org1MSP", "alice", strings.Repeat("a", 64)); err != nil {
		t.Fatal(err)
	}
	audit, err := c.GetCustodyResolution(ctx, "chip")
	if err != nil || audit.OwnerID != "alice" || audit.AuthorityID != "alice" || audit.TransactionID != "test-tx" || audit.ResolvedAtUTC == "" || audit.ApprovalHash != strings.Repeat("a", 64) {
		t.Fatal(audit, err)
	}
	if string(s.state["provenance/old"]) != string(legacy) {
		t.Fatal("legacy rewritten")
	}
	before := s.writes
	if err := c.ResolveLegacyCustody(ctx, "chip", "Org1MSP", "alice", strings.Repeat("a", 64)); err == nil || s.writes != before {
		t.Fatal("repeat allowed")
	}
	if err := c.ResolveLegacyCustody(ctx, "chip", "Org1MSP", "bob", strings.Repeat("b", 64)); err == nil || s.writes != before {
		t.Fatal("reassignment allowed")
	}
	if err := submit(c, ctx, shared); err != nil {
		t.Fatal("resolved owner cannot submit", err)
	}
	if err := c.RevokeProvenance(ctx, "old", strings.Repeat("a", 64)); err == nil {
		t.Fatal("old record ownership fabricated")
	}
	id.id = "outsider"
	id.msp = "Org3MSP"
	if _, err := c.GetCustodyResolution(ctx, "chip"); err == nil {
		t.Fatal("nonmember audit access")
	}
}

func TestCustodyAuditResponseSchema(t *testing.T) {
	c, ctx, s, id, _ := fixture()
	id.roles["semisecure.migration"] = "true"
	id.id = "migration-authority"
	s.state["chipScan/chip/old"] = []byte("hash")
	if err := c.ResolveLegacyCustody(ctx, "chip", "Org1MSP", "alice", strings.Repeat("a", 64)); err != nil {
		t.Fatal(err)
	}
	audit, err := c.GetCustodyResolution(ctx, "chip")
	if err != nil {
		t.Fatal(err)
	}
	if audit.AuthorityID == audit.OwnerID {
		t.Fatal("authority and target conflated")
	}
	components := metadata.ComponentMetadata{Schemas: map[string]metadata.ObjectMetadata{}}
	typ := reflect.TypeOf(audit)
	schema, err := metadata.GetSchema(typ, &components)
	if err != nil {
		t.Fatal(err)
	}
	md := metadata.ContractChaincodeMetadata{Components: components, Contracts: map[string]metadata.ContractMetadata{"contract": {Transactions: []metadata.TransactionMetadata{{Name: "read", Returns: metadata.ReturnMetadata{Schema: schema}}}}}}
	if err := md.CompileSchemas(); err != nil {
		t.Fatal(err)
	}
	returns := md.Contracts["contract"].Transactions[0].Returns
	if _, err := new(serializer.JSONSerializer).ToString(reflect.ValueOf(audit), typ, &returns, &components); err != nil {
		t.Fatal(err)
	}
}

func TestResolveLegacyCustodyDenials(t *testing.T) {
	for _, mode := range []string{"no-role", "wrong-role", "nonmember", "other-msp", "no-owner", "spaced-owner", "bad-hash", "no-history", "query-error", "close-error", "existing-owner", "existing-audit"} {
		t.Run(mode, func(t *testing.T) {
			c, ctx, s, id, _ := fixture()
			id.roles["semisecure.migration"] = "true"
			s.state["chipScan/chip/old"] = []byte("hash")
			msp, owner, approval := "Org1MSP", "alice", strings.Repeat("a", 64)
			switch mode {
			case "no-role":
				delete(id.roles, "semisecure.migration")
			case "wrong-role":
				id.roles["semisecure.migration"] = "TRUE"
			case "nonmember":
				id.msp = "Org3MSP"
			case "other-msp":
				msp = "Org2MSP"
			case "no-owner":
				owner = ""
			case "spaced-owner":
				owner = " alice "
			case "bad-hash":
				approval = "not-a-hash"
			case "no-history":
				delete(s.state, "chipScan/chip/old")
			case "query-error":
				s.historyError = fmt.Errorf("unavailable")
			case "close-error":
				s.closeError = fmt.Errorf("unavailable")
			case "existing-owner":
				s.state["chipOwner/chip"] = []byte(`["Org1MSP","bob"]`)
			case "existing-audit":
				s.state["chipCustodyResolution/chip"] = []byte(`{}`)
			}
			if err := c.ResolveLegacyCustody(ctx, "chip", msp, owner, approval); err == nil || s.writes != 0 {
				t.Fatalf("unsafe resolution %v writes=%d", err, s.writes)
			}
		})
	}
}
