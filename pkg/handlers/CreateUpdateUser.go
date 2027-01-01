package handlers

import (
	"fmt"

	"github.com/gin-gonic/gin"
	auth "github.com/prabhatsharma/zinc/pkg/auth"
)

func CreateUpdateUser(c *gin.Context) {
	fmt.Println("CreateUser")

	var user auth.ZincUser
	if err := c.ShouldBindJSON(&user); err != nil || user.ID == "" || (user.Role != "admin" && user.Role != "user") {
        c.JSON(400, gin.H{"error": "Invalid user request"})
        return
    }

	newUser, err := auth.CreateUser(user.ID, user.Name, user.Password, user.Role)

	if err != nil {
		c.JSON(200, gin.H{
			"message": err.Error(),
		})
		return
	}

	c.JSON(200, gin.H{
		"message": auth.SimpleUser{ID: newUser.ID, Name: newUser.Name, Role: newUser.Role, CreatedAt: newUser.CreatedAt, Timestamp: newUser.Timestamp},
	})
}
