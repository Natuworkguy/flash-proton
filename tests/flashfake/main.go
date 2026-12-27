// A fake Proton API, from Proton's own go-proton-api test server, for
// testing Flash's Proton Mail extension without a real account.
//
// It prints one JSON line, {"api": ..., "control": ..., "domain": ...},
// and serves until stdin closes. The control address answers
// /latest?user=NAME&label=ID&subject=OPTIONAL with that user's newest matching message there,
// decrypted with Proton's own library, to check what was sent.
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"runtime"

	"github.com/ProtonMail/gluon/async"
	"github.com/ProtonMail/go-proton-api"
	"github.com/ProtonMail/go-proton-api/server"
	"github.com/ProtonMail/gopenpgp/v2/crypto"
	"github.com/bradenaw/juniper/stream"
)

var users = map[string]string{
	"nathan": "correct horse battery",
	"friend": "friend password",
	"blind": "blind password",
	"otherblind": "otherblind password",
}

func main() {
	s := server.New(server.WithTLS(false))
	defer s.Close()
	url := s.GetHostURL()
	ctx := context.Background()
	m := proton.New(proton.WithHostURL(url), proton.WithTransport(proton.InsecureTransport()))
	defer m.Close()

	for _, name := range []string{"nathan", "friend", "blind", "otherblind"} {
		if _, _, err := s.CreateUser(name, []byte(users[name])); err != nil {
			panic(err)
		}
	}

	login := func(user string) (*proton.Client, []proton.Address, map[string]*crypto.KeyRing) {
		pass := users[user]
		c, _, err := m.NewClientWithLogin(ctx, user, []byte(pass))
		if err != nil {
			panic(err)
		}
		u, err := c.GetUser(ctx)
		if err != nil {
			panic(err)
		}
		addrs, err := c.GetAddresses(ctx)
		if err != nil {
			panic(err)
		}
		salts, err := c.GetSalts(ctx)
		if err != nil {
			panic(err)
		}
		keyPass, err := salts.SaltForKey([]byte(pass), u.Keys.Primary().ID)
		if err != nil {
			panic(err)
		}
		_, krs, err := proton.Unlock(u, addrs, keyPass, async.NoopPanicHandler{})
		if err != nil {
			panic(err)
		}
		return c, addrs, krs
	}

	// Nathan's inbox: a plain unread note, an HTML newsletter, one with
	// an attachment.
	c, addrs, krs := login("nathan")
	domain := s.GetDomain()
	literals := []struct {
		raw    string
		unread bool
	}{
		{"From: Alice Example <alice@example.com>\r\nTo: nathan@" + domain + "\r\nSubject: Lunch on Friday?\r\n" +
			"Message-ID: <lunch-1@example.com>\r\nDate: Wed, 25 Nov 2026 10:00:00 -0800\r\n" +
			"Content-Type: text/plain; charset=utf-8\r\n\r\nAre you free for lunch on Friday? The usual place at noon.\r\n", true},
		{"From: News <news@example.com>\r\nTo: nathan@" + domain + "\r\nSubject: Weekly digest\r\n" +
			"Message-ID: <digest-1@example.com>\r\nDate: Wed, 25 Nov 2026 11:00:00 -0800\r\n" +
			"Content-Type: text/html; charset=utf-8\r\n\r\n<html><head><style>p{color:red}</style></head><body><p>Three things <b>happened</b> this week.</p></body></html>\r\n", false},
		{"From: Bob Example <bob@example.com>\r\nTo: nathan@" + domain + "\r\nSubject: The report\r\n" +
			"Message-ID: <report-1@example.com>\r\nDate: Wed, 25 Nov 2026 12:00:00 -0800\r\n" +
			"MIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=XYZ\r\n\r\n" +
			"--XYZ\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nHere is the report you asked for.\r\n" +
			"--XYZ\r\nContent-Type: text/plain; name=report.txt\r\nContent-Disposition: attachment; filename=report.txt\r\n\r\nQ3 numbers: all up.\r\n" +
			"--XYZ--\r\n", true},
	}
	var reqs []proton.ImportReq
	for _, l := range literals {
		reqs = append(reqs, proton.ImportReq{
			Metadata: proton.ImportMetadata{
				AddressID: addrs[0].ID,
				LabelIDs:  []string{proton.InboxLabel},
				Flags:     proton.MessageFlagReceived,
				Unread:    proton.Bool(l.unread),
			},
			Message: []byte(l.raw),
		})
	}
	str, err := c.ImportMessages(ctx, krs[addrs[0].ID], runtime.NumCPU(), runtime.NumCPU(), reqs...)
	if err != nil {
		panic(err)
	}
	if _, err := stream.Collect(ctx, str); err != nil {
		panic(err)
	}
	c.Close()

	mux := http.NewServeMux()
	mux.HandleFunc("/latest", func(w http.ResponseWriter, r *http.Request) {
		user := r.URL.Query().Get("user")
		label := r.URL.Query().Get("label")
		if label == "" {
			label = proton.InboxLabel
		}
		c, _, krs := login(user)
		defer c.Close()
		metas, err := c.GetMessageMetadataPage(ctx, 0, 100, proton.MessageFilter{LabelID: label, Desc: true})
		if err != nil || len(metas) == 0 {
			http.Error(w, fmt.Sprint("no messages: ", err), 404)
			return
		}
		if subject := r.URL.Query().Get("subject"); subject != "" {
			filtered := metas[:0]
			for _, meta := range metas {
				if meta.Subject == subject {
					filtered = append(filtered, meta)
				}
			}
			metas = filtered
			if len(metas) == 0 {
				http.Error(w, "no matching messages", 404)
				return
			}
		}
		newest := metas[0]
		for _, meta := range metas {
			if meta.Time > newest.Time {
				newest = meta
			}
		}
		msg, err := c.GetMessage(ctx, newest.ID)
		if err != nil {
			http.Error(w, err.Error(), 500)
			return
		}
		body, err := msg.Decrypt(krs[msg.AddressID])
		if err != nil {
			body = []byte("DECRYPT FAILED: " + err.Error())
		}
		var to, cc, bcc []string
		for _, a := range msg.ToList {
			to = append(to, a.Address)
		}
		for _, a := range msg.CCList {
			cc = append(cc, a.Address)
		}
		for _, a := range msg.BCCList {
			bcc = append(bcc, a.Address)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"subject": msg.Subject, "body": string(body), "mime": msg.MIMEType,
			"sender": msg.Sender.Address, "to": to, "cc": cc, "bcc": bcc, "id": msg.ID,
			"labels": msg.LabelIDs, "count": len(metas), "external_id": msg.ExternalID,
		})
	})
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		panic(err)
	}
	go func() { _ = http.Serve(listener, mux) }()

	out, _ := json.Marshal(map[string]string{
		"api": url, "control": "http://" + listener.Addr().String(), "domain": domain,
	})
	fmt.Println(string(out))
	_, _ = io.Copy(io.Discard, os.Stdin)
}
