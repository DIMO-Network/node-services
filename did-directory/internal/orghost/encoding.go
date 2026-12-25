package orghost

import (
	"github.com/DIMO-Network/node-services/internal/httpmw"
	"github.com/gofiber/fiber/v2"
)

// refuseCompressedBody answers 415 to a request whose body is compressed
// (httpmw.EncodedBody): maxBodyBytes counts the bytes received, not what they
// decode to. Nothing that calls this host compresses what it sends.
func refuseCompressedBody(c *fiber.Ctx) error {
	if httpmw.EncodedBody(c.Request().Header.PeekAll(fiber.HeaderContentEncoding)) {
		return c.Status(fiber.StatusUnsupportedMediaType).JSON(fiber.Map{
			"error": "send the body uncompressed: Content-Encoding is not accepted", "code": "unsupported_encoding",
		})
	}
	return c.Next()
}
