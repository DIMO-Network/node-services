package config

import "testing"

func TestValidate_GRPCPortZeroDisables(t *testing.T) {
	s := Settings{Port: 8080, GRPCPort: 0, MonPort: 8888, DIMORegistryChainID: 137}
	if err := s.Validate(); err != nil {
		t.Fatalf("GRPC_PORT=0 should disable gRPC, got %v", err)
	}
	s.GRPCPort = -1
	if err := s.Validate(); err == nil {
		t.Fatal("GRPC_PORT=-1 must be rejected")
	}
}
