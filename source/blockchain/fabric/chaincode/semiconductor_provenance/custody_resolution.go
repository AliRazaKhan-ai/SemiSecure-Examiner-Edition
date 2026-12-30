package main

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/hyperledger/fabric-contract-api-go/v2/contractapi"
)

type CustodyResolution struct {
	ChipID        string `json:"chip_id"`
	OwnerMSP      string `json:"owner_msp"`
	OwnerID       string `json:"owner_id"`
	AuthorityMSP  string `json:"authority_msp"`
	AuthorityID   string `json:"authority_id"`
	ApprovalHash  string `json:"approval_hash"`
	TransactionID string `json:"transaction_id"`
	ResolvedAtUTC string `json:"resolved_at_utc"`
}

// ResolveLegacyCustody assigns future custody only, never ownership of old records.
// ApprovalHash commits to externally reviewed authorization; it does not prove it.
func (c *ProvenanceContract) ResolveLegacyCustody(ctx contractapi.TransactionContextInterface, chipID, ownerMSP, ownerID, approvalHash string) error {
	authorityMSP, authorityID, err := requireRole(ctx, "migration")
	if err != nil {
		return err
	}
	if chipID == "" || strings.TrimSpace(chipID) != chipID || ownerID == "" || strings.TrimSpace(ownerID) != ownerID || len(ownerID) > 4096 {
		return fmt.Errorf("invalid chip or owner identity")
	}
	if ownerMSP != authorityMSP {
		return fmt.Errorf("migration authority may resolve only its own MSP")
	}
	if err := validateHash(approvalHash); err != nil {
		return fmt.Errorf("approval hash: %w", err)
	}
	ownerKey, err := ctx.GetStub().CreateCompositeKey("chipOwner", []string{chipID})
	if err != nil {
		return err
	}
	auditKey, err := ctx.GetStub().CreateCompositeKey("chipCustodyResolution", []string{chipID})
	if err != nil {
		return err
	}
	for _, key := range []string{ownerKey, auditKey} {
		value, err := ctx.GetStub().GetState(key)
		if err != nil {
			return err
		}
		if value != nil {
			return fmt.Errorf("custody already assigned or resolution already recorded")
		}
	}
	history, err := ctx.GetStub().GetStateByPartialCompositeKey("chipScan", []string{chipID})
	if err != nil {
		return err
	}
	present := history.HasNext()
	if err := history.Close(); err != nil {
		return err
	}
	if !present {
		return fmt.Errorf("no legacy chip history to resolve")
	}
	now, err := timestampUTC(ctx)
	if err != nil {
		return err
	}
	audit := CustodyResolution{chipID, ownerMSP, ownerID, authorityMSP, authorityID, approvalHash, ctx.GetStub().GetTxID(), now}
	encoded, err := json.Marshal(audit)
	if err != nil {
		return err
	}
	owner, err := json.Marshal([]string{ownerMSP, ownerID})
	if err != nil {
		return err
	}
	if err := ctx.GetStub().PutState(auditKey, encoded); err != nil {
		return err
	}
	return ctx.GetStub().PutState(ownerKey, owner)
}

func (c *ProvenanceContract) GetCustodyResolution(ctx contractapi.TransactionContextInterface, chipID string) (*CustodyResolution, error) {
	if _, _, err := requireMember(ctx); err != nil {
		return nil, err
	}
	key, err := ctx.GetStub().CreateCompositeKey("chipCustodyResolution", []string{chipID})
	if err != nil {
		return nil, err
	}
	encoded, err := ctx.GetStub().GetState(key)
	if err != nil {
		return nil, err
	}
	if encoded == nil {
		return nil, fmt.Errorf("custody resolution not found")
	}
	var result CustodyResolution
	if err := json.Unmarshal(encoded, &result); err != nil {
		return nil, err
	}
	return &result, nil
}
