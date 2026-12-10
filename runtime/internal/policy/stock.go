package policy

import (
	"fmt"
	"os"
	"path/filepath"
)

// StockDir is the immutable firmware policy for one routing profile.
func StockDir(image, mode string) string {
	profile := "full-proxy"
	if mode == ModeTunnel {
		profile = "tunnel"
	}
	return filepath.Join(image, "stock", profile)
}

// LoadStockAt resolves the owner's overlay, stock policy, or neutral
// recovery policy. Older images without stock profiles keep their original
// routing behavior when the runtime is updated independently.
func LoadStockAt(overlay, image, mode string, expectedOverlay bool) (*Policy, string, error, error) {
	p, overlayErr := loadOverlay(overlay)
	if p != nil {
		return p, overlay, nil, nil
	}
	if overlayErr == nil && expectedOverlay {
		overlayErr = fmt.Errorf("private policy overlay missing; restore its backup or import a policy")
	}
	if overlayErr != nil || mode == ModeFull {
		p, err := Load(image)
		return p, image, overlayErr, err
	}
	stock := StockDir(image, mode)
	p, stockErr := Load(stock)
	if stockErr == nil {
		return p, stock, nil, nil
	}
	p, err := Load(image)
	if err == nil && !p.stockProfiles && os.IsNotExist(stockErr) {
		if _, statErr := os.Lstat(stock); os.IsNotExist(statErr) {
			return p, image, nil, nil
		}
	}
	return p, image, fmt.Errorf("firmware routing profile rejected: %w", stockErr), err
}
