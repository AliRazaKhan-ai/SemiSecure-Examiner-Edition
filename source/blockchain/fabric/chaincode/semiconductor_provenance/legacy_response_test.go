package main

import (
 "encoding/json"
 "reflect"
 "testing"
 "github.com/hyperledger/fabric-contract-api-go/v2/metadata"
 "github.com/hyperledger/fabric-contract-api-go/v2/serializer"
)

func TestLegacyFabricResponseSchema(t *testing.T) {
 legacy:=&ProvenanceRecord{ScanID:"old",ChipID:"chip",RecordJSON:`{"historic":true}`}
 current:=&ProvenanceRecord{ScanID:"new",ChipID:"chip",OwnerMSP:"Org1MSP",OwnerID:"alice",PrivateDataHash:"commitment"}
 for _,value:=range []interface{}{legacy,[]*ProvenanceRecord{legacy},current} {
  typ:=reflect.TypeOf(value)
  t.Run(typ.String()+"/"+reflect.ValueOf(value).Kind().String(),func(t *testing.T){
   components:=metadata.ComponentMetadata{Schemas:map[string]metadata.ObjectMetadata{}}
   schema,err:=metadata.GetSchema(typ,&components);if err!=nil {t.Fatal(err)}
   md:=metadata.ContractChaincodeMetadata{Components:components,Contracts:map[string]metadata.ContractMetadata{"contract":{Transactions:[]metadata.TransactionMetadata{{Name:"read",Returns:metadata.ReturnMetadata{Schema:schema}}}}}}
   if err:=md.CompileSchemas();err!=nil {t.Fatal(err)}
   returns:=md.Contracts["contract"].Transactions[0].Returns
   output,err:=new(serializer.JSONSerializer).ToString(reflect.ValueOf(value),typ,&returns,&components)
   if err!=nil {t.Fatal("Fabric response rejected:",err)}
   expected,_:=json.Marshal(value)
   if output!=string(expected) {t.Fatal("response changed",output)}
   for _,field:=range components.Schemas["ProvenanceRecord"].Required {
    if field=="owner_id"||field=="owner_msp"||field=="private_data_hash" {t.Fatal("legacy field required",field)}
   }
  })
 }
}
