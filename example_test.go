package gosmtp_test

import (
	"context"
	"fmt"
	"time"

	"github.com/Morditux/gosmtp"
)

func ExampleNew() {
	client, err := gosmtp.New(gosmtp.Config{
		Host:       "smtp.example.com",
		Port:       587,
		Username:   "user@example.com",
		Password:   "super-secret",
		From:       "Sender <user@example.com>",
		Encryption: gosmtp.EncryptionSTARTTLS,
		Timeout:    15 * time.Second,
	})
	if err != nil {
		fmt.Println("config error:", err)
		return
	}

	// Config.String() automatically redacts the password.
	fmt.Println(client.Config().Port)
	// Output: 587
}

func ExampleNewMessage() {
	msg := gosmtp.NewMessage().
		SetFrom("Sender <sender@example.com>").
		AddTo("recipient@example.com").
		AddCC("cc@example.com").
		AddCCI("hidden@example.com").
		SetSubject("Monthly Report").
		SetBody("Plain text fallback").
		SetHTMLBody("<p>HTML content</p>")

	rcpts, err := msg.Recipients()
	if err != nil {
		fmt.Println("error:", err)
		return
	}
	fmt.Println(len(rcpts))
	// Output: 3
}

func ExampleClient_DialContext() {
	client, err := gosmtp.New(gosmtp.Config{
		Host:       "smtp.example.com",
		From:       "sender@example.com",
		Encryption: gosmtp.EncryptionSTARTTLS,
	})
	if err != nil {
		return
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// Use client.Ping(ctx), client.SendBatch(ctx, msgs...), or client.DialContext(ctx)
	// when communicating with a live SMTP server.
	_ = client
	_ = ctx
}
