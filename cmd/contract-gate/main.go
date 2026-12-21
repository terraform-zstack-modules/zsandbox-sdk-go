// Command contract-gate compares the SDK contract against a digest-pinned baseline.
package main

import (
	"errors"
	"flag"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"regexp"

	"github.com/terraform-zstack-modules/zsandbox-sdk-go/internal/contractpolicy"
)

func main() {
	log.SetFlags(0)
	baseline := flag.String("baseline", "", "trusted baseline contract")
	digest := flag.String("baseline-sha256", "", "trusted SHA-256 supplied independently of the candidate")
	candidate := flag.String("candidate", "", "candidate contract")
	evidence := flag.String("approval-dir", "", "directory with the signed approval manifest and its evidence")
	key := flag.String("approval-key", "", "trusted signer RSA public key")
	flag.Parse()
	if err := verifyPinned(*baseline, *candidate, *digest, *evidence, *key); err != nil {
		log.Fatalf("SDK contract gate: %v", err)
	}
}

var baselineDigest = regexp.MustCompile(`^[a-f0-9]{64}$`)

func verifyPinned(baselinePath, candidatePath, trustedDigest, approvalDir, trustKey string) error {
	if !baselineDigest.MatchString(trustedDigest) {
		return errors.New("a trusted baseline SHA-256 is required")
	}
	baselineInfo, err := os.Stat(baselinePath)
	if err != nil {
		return fmt.Errorf("read baseline: %w", err)
	}
	candidateInfo, err := os.Stat(candidatePath)
	if err != nil {
		return fmt.Errorf("read candidate: %w", err)
	}
	if os.SameFile(baselineInfo, candidateInfo) {
		return errors.New("candidate cannot serve as its own baseline")
	}
	baseline, err := os.ReadFile(baselinePath)
	if err != nil {
		return fmt.Errorf("read baseline: %w", err)
	}
	if contractpolicy.SHA256Digest(baseline) != "sha256:"+trustedDigest {
		return errors.New("trusted baseline digest mismatch")
	}
	candidate, err := os.ReadFile(candidatePath)
	if err != nil {
		return fmt.Errorf("read candidate: %w", err)
	}
	return compare(baseline, candidate, approvalDir, trustKey)
}

func compare(baseline, candidate []byte, approvalDir, trustKey string) error {
	switch result := contractpolicy.Compatibility(baseline, candidate); result {
	case "identical", "additive":
		fmt.Printf("SDK contract compatibility: %s\n", result)
		return nil
	case "breaking":
		if approvalDir == "" || trustKey == "" {
			return errors.New("breaking SDK contract requires signed approval evidence and a trusted public key")
		}
		err := contractpolicy.ValidateOpenAPIBreakingEvidence(
			filepath.Join(approvalDir, "manifest.json"), filepath.Join(approvalDir, "manifest.sig"),
			trustKey, baseline, candidate)
		if err != nil {
			return fmt.Errorf("breaking SDK contract approval rejected: %w", err)
		}
		fmt.Println("SDK contract compatibility: breaking change with verified approval")
		return nil
	default:
		return errors.New("invalid baseline or candidate contract")
	}
}
