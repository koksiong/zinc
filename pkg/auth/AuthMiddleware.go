package auth

import (
	"context"
	"crypto/subtle"

	"github.com/blugelabs/bluge"
	"github.com/prabhatsharma/zinc/pkg/core"
	"github.com/rs/zerolog/log"

	"github.com/gin-gonic/gin"
)

func ZincAuthMiddleware(c *gin.Context) {
	// Get the Basic Authentication credentials
	user, password, hasAuth := c.Request.BasicAuth()

	if hasAuth {
		result, authenticatedUser := VerifyCredentials(user, password)
		if result {
			c.Set("authenticatedRole", authenticatedUser.Role)
			c.Next()
		} else {
			c.AbortWithStatusJSON(401, gin.H{
				"auth": "Invalid credentials",
			})
			return
		}
	} else {
		c.AbortWithStatusJSON(401, gin.H{
			"auth": "Missing credentials",
		})
		return
	}
}

// ZincAdminMiddleware must run after ZincAuthMiddleware.
func ZincAdminMiddleware(c *gin.Context) {
    if c.GetString("authenticatedRole") != "admin" {
        c.AbortWithStatusJSON(403, gin.H{"error": "Forbidden"})
        return
    }
    c.Next()
}

func VerifyCredentials(user, password string) (bool, SimpleUser) {

	var sUser SimpleUser
	reader, err := core.ZINC_SYSTEM_INDEX_LIST["_users"].Writer.Reader()
    if err != nil {
        return false, sUser
    }
    defer reader.Close()
	termQuery := bluge.NewTermQuery(user).SetField("_id")

	searchRequest := bluge.NewTopNSearch(1000, termQuery)

	dmi, err := reader.Search(context.Background(), searchRequest)
	if err != nil {
		log.Print("error executing search: %v", err)
        return false, sUser
    }

	storedSalt := ""
	storedPassword := ""

	next, err := dmi.Next()

	for err == nil && next != nil {
		err = next.VisitStoredFields(func(field string, value []byte) bool {

			if field == "salt" {
				storedSalt = string(value)
			}
			if field == "_id" {
				sUser.ID = string(value)
			}

			if field == "password" {
				storedPassword = string(value)
			}

			if field == "name" {
				sUser.Name = string(value)
			}

			if field == "role" {
				sUser.Role = string(value)
			}

			return true
		})
		if err != nil {
			log.Print("error accessing stored fields: %v", err)
            return false, SimpleUser{}
        }

		incomingEncryptedPassword := GeneratePassword(password, storedSalt)

		if storedPassword != "" && subtle.ConstantTimeCompare([]byte(incomingEncryptedPassword), []byte(storedPassword)) == 1 {
			return true, sUser
		}

		next, err = dmi.Next()
	}

	return false, SimpleUser{}
}
