package transport

import (
	"encoding/hex"
	"fmt"
	"strings"

	"filippo.io/edwards25519"
	"github.com/xtls/xray-core/proxy/singbox/extra/sudoku/transport/crypto"
	"github.com/xtls/xray-core/proxy/singbox/extra/sudoku/transport/obfs/sudoku"
)

func NewTable(key string, tableType string) *sudoku.Table {
	table, err := NewTableWithCustom(key, tableType, "")
	if err != nil {
		panic(fmt.Sprintf("[Sudoku] failed to init tables: %v", err))
	}
	return table
}

func NewTableWithCustom(key string, tableType string, customTable string) (*sudoku.Table, error) {
	table, err := sudoku.NewTableWithCustom(key, tableType, customTable)
	if err != nil {
		return nil, err
	}
	return table, nil
}

func ClientAEADSeed(key string) string {
	key = strings.TrimSpace(key)
	if key == "" {
		return ""
	}

	b, err := hex.DecodeString(key)
	if err != nil {
		return key
	}

	if len(b) == 32 {
		if p, err := new(edwards25519.Point).SetBytes(b); err == nil {
			return hex.EncodeToString(p.Bytes())
		}
	}
	if len(b) != 64 && len(b) != 32 {
		return key
	}
	if recovered, err := crypto.RecoverPublicKey(key); err == nil {
		return crypto.EncodePoint(recovered)
	}
	return key
}

func ServerAEADSeed(key string) string {
	key = strings.TrimSpace(key)
	if key == "" {
		return ""
	}

	b, err := hex.DecodeString(key)
	if err != nil {
		return key
	}

	if len(b) == 32 {
		if p, err := new(edwards25519.Point).SetBytes(b); err == nil {
			return hex.EncodeToString(p.Bytes())
		}
	}

	return ClientAEADSeed(key)
}

func GenKeyPair() (privateKey, publicKey string, err error) {
	pair, err := crypto.GenerateMasterKey()
	if err != nil {
		return "", "", err
	}
	availablePrivateKey, err := crypto.SplitPrivateKey(pair.Private)
	if err != nil {
		return "", "", err
	}
	return availablePrivateKey, crypto.EncodePoint(pair.Public), nil
}
