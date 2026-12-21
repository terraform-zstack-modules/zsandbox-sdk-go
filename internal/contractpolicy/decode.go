package contractpolicy

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
)

func decodeContract(data []byte, target *map[string]any) error {
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	if err := decoder.Decode(target); err != nil {
		return err
	}
	if err := decoder.Decode(new(any)); !errors.Is(err, io.EOF) {
		return errors.New("trailing contract data")
	}
	object := *target
	version, _ := object["openapi"].(string)
	paths, _ := object["paths"].(map[string]any)
	components, _ := object["components"].(map[string]any)
	if version != "3.1.0" || len(paths) == 0 || len(components) == 0 {
		return errors.New("expected a Sandbox OpenAPI 3.1.0 JSON contract")
	}
	return nil
}
