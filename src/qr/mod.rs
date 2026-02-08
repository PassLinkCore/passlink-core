//! QR code generation and scanning.

use qrcode::{QrCode, EcLevel};
use image::{Luma, ImageBuffer};

use crate::protocol::{BridgeSession, QrCodeData};
use crate::{Error, Result};

/// QR code size in pixels.
pub const QR_SIZE: u32 = 250;

/// Generate QR code image for a bridge session.
pub fn generate_session_qr(
    session: &BridgeSession,
    host: &str,
) -> Result<ImageBuffer<Luma<u8>, Vec<u8>>> {
    let qr_data = QrCodeData::new(
        session.id(),
        session.public_key().clone(),
        host,
    );

    generate_qr(&qr_data.to_url())
}

/// Generate QR code image from URL string.
pub fn generate_qr(data: &str) -> Result<ImageBuffer<Luma<u8>, Vec<u8>>> {
    let code = QrCode::with_error_correction_level(data, EcLevel::M)
        .map_err(|e| Error::InvalidInput(format!("Failed to create QR code: {}", e)))?;

    let image = code.render::<Luma<u8>>()
        .min_dimensions(QR_SIZE, QR_SIZE)
        .build();

    Ok(image)
}

/// Generate QR code as PNG bytes.
pub fn generate_qr_png(data: &str) -> Result<Vec<u8>> {
    let image = generate_qr(data)?;

    let mut bytes: Vec<u8> = Vec::new();
    let mut cursor = std::io::Cursor::new(&mut bytes);

    image::DynamicImage::ImageLuma8(image)
        .write_to(&mut cursor, image::ImageFormat::Png)
        .map_err(|e| Error::Internal(format!("Failed to encode PNG: {}", e)))?;

    Ok(bytes)
}

/// Generate QR code as base64-encoded PNG.
pub fn generate_qr_base64(data: &str) -> Result<String> {
    let png_bytes = generate_qr_png(data)?;

    use base64::Engine;
    let base64 = base64::engine::general_purpose::STANDARD.encode(&png_bytes);

    Ok(format!("data:image/png;base64,{}", base64))
}

/// QR code generator with session management.
pub struct QrGenerator {
    host: String,
}

impl QrGenerator {
    /// Create new generator with signaling host.
    pub fn new(host: impl Into<String>) -> Self {
        Self { host: host.into() }
    }

    /// Generate QR code for session.
    pub fn generate(&self, session: &BridgeSession) -> Result<GeneratedQr> {
        let qr_data = QrCodeData::new(
            session.id(),
            session.public_key().clone(),
            &self.host,
        );

        let url = qr_data.to_url();
        let image = generate_qr(&url)?;
        let png = generate_qr_png(&url)?;
        let base64 = {
            use base64::Engine;
            format!(
                "data:image/png;base64,{}",
                base64::engine::general_purpose::STANDARD.encode(&png)
            )
        };

        Ok(GeneratedQr {
            url,
            image,
            png,
            base64,
        })
    }
}

/// Generated QR code with multiple formats.
pub struct GeneratedQr {
    /// The URL encoded in the QR code.
    pub url: String,
    /// Grayscale image.
    pub image: ImageBuffer<Luma<u8>, Vec<u8>>,
    /// PNG bytes.
    pub png: Vec<u8>,
    /// Base64-encoded PNG (data URI).
    pub base64: String,
}

impl GeneratedQr {
    /// Get image width.
    pub fn width(&self) -> u32 {
        self.image.width()
    }

    /// Get image height.
    pub fn height(&self) -> u32 {
        self.image.height()
    }

    /// Save to file.
    pub fn save(&self, path: &str) -> Result<()> {
        self.image
            .save(path)
            .map_err(|e| Error::Internal(format!("Failed to save QR: {}", e)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::BridgeSession;

    #[test]
    fn test_generate_qr() {
        let image = generate_qr("https://example.com").unwrap();

        assert!(image.width() >= QR_SIZE);
        assert!(image.height() >= QR_SIZE);
    }

    #[test]
    fn test_generate_session_qr() {
        let session = BridgeSession::new();
        let image = generate_session_qr(&session, "signal.passlink.io").unwrap();

        assert!(image.width() >= QR_SIZE);
    }

    #[test]
    fn test_generate_qr_png() {
        let png = generate_qr_png("test").unwrap();

        // PNG magic bytes
        assert!(png.starts_with(&[0x89, 0x50, 0x4E, 0x47]));
    }

    #[test]
    fn test_generate_qr_base64() {
        let base64 = generate_qr_base64("test").unwrap();

        assert!(base64.starts_with("data:image/png;base64,"));
    }

    #[test]
    fn test_qr_generator() {
        let generator = QrGenerator::new("signal.passlink.io");
        let session = BridgeSession::new();

        let qr = generator.generate(&session).unwrap();

        assert!(!qr.url.is_empty());
        assert!(!qr.png.is_empty());
        assert!(qr.base64.starts_with("data:image/png;base64,"));
    }
}
