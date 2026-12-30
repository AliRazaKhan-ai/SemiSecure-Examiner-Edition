package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"

	"github.com/hyperledger/fabric-contract-api-go/v2/contractapi"
)

type SharedRecord struct {
	SchemaVersion   string `json:"schema_version"`
	ScanID          string `json:"scan_id"`
	ChipID          string `json:"chip_id"`
	PrivateDataHash string `json:"private_data_hash"`
}

type PrivateRecord struct {
	SchemaVersion string                 `json:"schema_version"`
	ScanID        string                 `json:"scan_id"`
	ChipID        string                 `json:"chip_id"`
	Nonce         string                 `json:"nonce"`
	Provenance    map[string]interface{} `json:"provenance"`
	Supplemental  json.RawMessage        `json:"supplemental"`
}

func strictJSON(data []byte, out interface{}) error {
	if err := rejectDuplicateKeys(json.NewDecoder(bytes.NewReader(data))); err != nil {
		return err
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(out); err != nil {
		return err
	}
	if err := decoder.Decode(new(interface{})); err != io.EOF {
		return fmt.Errorf("expected one JSON document")
	}
	return nil
}

func rejectDuplicateKeys(decoder *json.Decoder) error {
	token, err := decoder.Token()
	if err != nil {
		return err
	}
	delimiter, ok := token.(json.Delim)
	if !ok {
		return nil
	}
	if delimiter == '{' {
		seen := map[string]bool{}
		for decoder.More() {
			token, err := decoder.Token()
			if err != nil {
				return err
			}
			key, ok := token.(string)
			if !ok || seen[key] {
				return fmt.Errorf("duplicate or invalid JSON key")
			}
			seen[key] = true
			if err := rejectDuplicateKeys(decoder); err != nil {
				return err
			}
		}
	} else if delimiter == '[' {
		for decoder.More() {
			if err := rejectDuplicateKeys(decoder); err != nil {
				return err
			}
		}
	} else {
		return fmt.Errorf("invalid JSON delimiter")
	}
	_, err = decoder.Token()
	return err
}

func validatePrivate(data []byte, shared SharedRecord) error {
	digest := sha256.Sum256(data)
	if len(data) == 0 || hex.EncodeToString(digest[:]) != shared.PrivateDataHash {
		return fmt.Errorf("private evidence commitment mismatch")
	}
	var private PrivateRecord
	if err := strictJSON(data, &private); err != nil {
		return fmt.Errorf("private schema: %w", err)
	}
	if private.SchemaVersion != "2.0" || private.ScanID != shared.ScanID || private.ChipID != shared.ChipID ||
		private.Provenance["scan_id"] != shared.ScanID || private.Provenance["chip_id"] != shared.ChipID {
		return fmt.Errorf("private evidence identity/schema mismatch")
	}
	if err := validateHash(private.Nonce); err != nil {
		return fmt.Errorf("private nonce: %w", err)
	}
	return nil
}

// This bounded policy matches the checked-in collection membership. Roles must
// be certified by the organization CA; unannotated development identities deny.
func requireMember(ctx contractapi.TransactionContextInterface) (string, string, error) {
	identity := ctx.GetClientIdentity()
	msp, err := identity.GetMSPID()
	if err != nil {
		return "", "", err
	}
	if msp != "Org1MSP" && msp != "Org2MSP" {
		return "", "", fmt.Errorf("client is not a collection member")
	}
	id, err := identity.GetID()
	if err != nil || id == "" {
		return "", "", fmt.Errorf("client identity unavailable")
	}
	return msp, id, nil
}

func requireRole(ctx contractapi.TransactionContextInterface, role string) (string, string, error) {
	msp, id, err := requireMember(ctx)
	if err != nil {
		return "", "", err
	}
	value, found, err := ctx.GetClientIdentity().GetAttributeValue("semisecure." + role)
	if err != nil || !found || value != "true" {
		return "", "", fmt.Errorf("client lacks %s role", role)
	}
	return msp, id, nil
}

func requireOwner(ctx contractapi.TransactionContextInterface, record *ProvenanceRecord) error {
	msp, id, err := requireMember(ctx)
	if err != nil {
		return err
	}
	if record.OwnerMSP == "" || record.OwnerID == "" || record.OwnerMSP != msp || record.OwnerID != id {
		return fmt.Errorf("client is not the record owner")
	}
	return nil
}
