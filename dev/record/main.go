// record: the README's demo video. It drives Cherry's real UI in headless
// Chromium the way an analyst does (choose the guest, upload the sample,
// run, watch the cards arrive, open the tree, ATT&CK, IOCs and a card's
// details) and records the viewport to an H.264 MP4 with ffmpeg.
//
// Point it at a Cherry that has a guest ready (e.g. an SSH tunnel to a lab
// host). It submits the sample for real: run it only where that sample may
// run (a malware sample: an isolated lab, offline).
//
// Timing: frames are captured at a fixed rate (-fps) and encoded at that
// rate, so the video is real time, except while waiting for the run, where
// one frame is kept every -speed frames (a time-lapse, said in the caption).
// A fixed rate and not Page.startScreencast: screencast frames only arrive
// when the page changes, which makes ffmpeg timing uneven.
//
// The caption bar is injected into the page by the recorder (#rec-caption);
// it is not part of Cherry's UI.
//
// -submit <shell command> starts the run instead of uploading -sample from
// this machine, for live malware that must stay in the lab.
//
// -screen N shows the guest's live desktop (the Screen tab) right after the
// run starts: N seconds time-lapsed (-speed) while the first frame arrives,
// then -type has the "analyst" click the middle of the desktop and type
// that text, in real time: the interactive part of an interactive sandbox.
// The first frame was raw pixels (about 1.9 MB at 800x600), which took tens
// of seconds over a slow link to a cloud lab; it now goes out zlib-compressed
// (about 35-75 KB for a desktop, #45; not re-timed in the lab yet), so N can
// be small. Later updates are small either way. Clicks and keys go through
// the page's own canvas handlers (CDP input events), the same path as a real
// analyst's.
//
//	go run ./dev/record -url http://127.0.0.1:8190 -sample s.zip -os win11 \
//	  -net 1 -duration 120 -guest 10.77.2.20 -out docs/media/demo.mp4
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/chromedp/cdproto/page"
	"github.com/chromedp/chromedp"
)

func main() {
	url := flag.String("url", "http://127.0.0.1:5006", "Cherry UI")
	sample := flag.String("sample", "", "sample .zip to submit")
	osName := flag.String("os", "win11", "guest system (the Run form's value)")
	netMode := flag.String("net", "1", "network: 0 internet, 1 offline")
	duration := flag.Int("duration", 120, "run length in seconds (the form's values: 60, 120, 300, 600)")
	guest := flag.String("guest", "", "guest address (remote guests)")
	out := flag.String("out", "demo.mp4", "output MP4")
	fps := flag.Int("fps", 5, "frames per second")
	speed := flag.Int("speed", 5, "time-lapse factor while the run is in progress")
	browser := flag.String("browser", "chromium", "Chromium or Chrome binary")
	submit := flag.String("submit", "", "shell command that starts the run instead of uploading -sample from this machine")
	screen := flag.Int("screen", 0, "seconds to show the guest's live desktop after the run starts (0: skip)")
	typeText := flag.String("type", "", "with -screen: text the analyst types into the desktop")
	flag.Parse()
	if (*sample == "") == (*submit == "") {
		log.Fatal("give -sample or -submit")
	}
	frames, err := os.MkdirTemp("", "cherry-record-")
	if err != nil {
		log.Fatal(err)
	}
	defer os.RemoveAll(frames)

	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(*duration)*time.Second+15*time.Minute)
	defer cancel()
	actx, acancel := chromedp.NewExecAllocator(ctx, append(chromedp.DefaultExecAllocatorOptions[:],
		chromedp.ExecPath(*browser), chromedp.WindowSize(1440, 900))...)
	defer acancel()
	bctx, bcancel := chromedp.NewContext(actx)
	defer bcancel()
	if err := chromedp.Do(bctx, chromedp.EmulateViewport(1440, 900), chromedp.Navigate(*url),
		chromedp.WaitVisible(chromedp.ID("b-run"))); err != nil {
		log.Fatalf("open %s: %v", *url, err)
	}

	// ---- the capture loop: every tick a JPEG; while lapse > 1 only every
	// lapse-th tick is kept ----
	var lapse atomic.Int64
	lapse.Store(1)
	var n atomic.Int64
	stop := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		q := int64(85)
		tick := time.NewTicker(time.Second / time.Duration(*fps))
		defer tick.Stop()
		for i := int64(0); ; i++ {
			select {
			case <-stop:
				return
			case <-tick.C:
			}
			if i%lapse.Load() != 0 {
				continue
			}
			r, err := chromedp.Call(bctx, page.CaptureScreenshot, page.CaptureScreenshotParams{Format: page.CaptureScreenshotFormatJpeg, Quality: &q})
			if err != nil {
				continue
			}
			os.WriteFile(filepath.Join(frames, fmt.Sprintf("%06d.jpg", n.Add(1))), r.Data, 0o644)
		}
	}()

	js := func(s string) {
		if _, err := chromedp.Run(bctx, chromedp.Evaluate[any]("("+s+", 0)")); err != nil {
			log.Printf("js: %v", err)
		}
	}
	caption := func(s string) {
		log.Printf("caption: %s", s)
		b, _ := json.Marshal(s)
		js(`(() => { let c = document.getElementById("rec-caption");
		  if (!c) { c = document.createElement("div"); c.id = "rec-caption";
		    c.style.cssText = "position:fixed;left:50%;bottom:24px;transform:translateX(-50%);z-index:99999;" +
		      "background:rgba(20,20,24,.88);color:#fff;font:600 20px/1.35 system-ui,sans-serif;padding:12px 22px;" +
		      "border-radius:10px;max-width:80%;text-align:center;box-shadow:0 6px 24px rgba(0,0,0,.3)";
		    document.body.appendChild(c) }
		  c.textContent = ` + string(b) + `; })()`)
	}
	wait := func(d time.Duration) { time.Sleep(d) }
	do := func(what string, a ...chromedp.Action[chromedp.Void]) {
		log.Printf("step: %s", what)
		// a missing element would make chromedp wait forever
		sctx, scancel := context.WithTimeout(bctx, 20*time.Second)
		defer scancel()
		if err := chromedp.Do(sctx, a...); err != nil {
			log.Printf("%s: %v", what, err)
		}
	}
	tab := func(name string) chromedp.Action[chromedp.Void] {
		return chromedp.Click(chromedp.CSS(`[data-tab="` + name + `"]`))
	}
	scroll := func(y int) { js(`window.scrollTo({top: ` + strconv.Itoa(y) + `, behavior: "smooth"})`) }

	// ---- the tour ----
	caption("Cherry: an interactive malware sandbox. Run a sample, watch it live.")
	wait(4 * time.Second)
	caption("1. Choose the guest, run length and network, then pick the sample")
	do("form", chromedp.SetValue(chromedp.ID("os"), *osName), chromedp.SetValue(chromedp.ID("net"), *netMode),
		chromedp.SetValue(chromedp.ID("duration"), strconv.Itoa(*duration)))
	if *guest != "" {
		do("guest", chromedp.SetValue(chromedp.ID("guest"), *guest))
	}
	// SetValue does not fire change: the form's hints (the internet warning)
	// follow these fields' change events.
	js(`["os", "net", "duration", "guest"].forEach(id => document.getElementById(id)?.dispatchEvent(new Event("change", {bubbles: true})))`)
	if *submit == "" {
		abs, _ := filepath.Abs(*sample)
		do("upload", chromedp.SetUploadFiles(chromedp.ID("sample"), []string{abs}))
		wait(4 * time.Second)
		caption("2. Run: Cherry hands the sample to a fresh guest and starts it")
		do("run", chromedp.Click(chromedp.ID("b-run")))
	} else {
		// -submit: live malware must not be on the recording machine, so the
		// run is started where the sample is (Cherry's own POST /api/run);
		// the caption says so. The UI follows the new live session as usual.
		wait(3 * time.Second)
		caption("2. Run: the sample is submitted from the lab host (live malware never touches this machine)")
		c := exec.Command("sh", "-c", *submit)
		c.Stdout, c.Stderr = os.Stderr, os.Stderr
		if err := c.Run(); err != nil {
			log.Fatalf("submit: %v", err)
		}
	}
	wait(3 * time.Second)

	// the run's end is fixed by its start, whatever the screen segment takes
	end := time.Now().Add(time.Duration(*duration)*time.Second + 20*time.Second)
	if *screen > 0 {
		caption("The guest's live desktop, in the browser: watch the sample run")
		// the agent reports its screen server a few seconds after the run
		// starts; the tab connects once, on opening
		wait(8 * time.Second)
		do("screen", tab("screen"))
		lapse.Store(int64(*speed))
		caption(fmt.Sprintf("The guest's live desktop, in the browser (%d× speed)", *speed))
		wait(time.Duration(*screen) * time.Second)
		lapse.Store(1)
		if *typeText != "" {
			caption("Interactive: the analyst clicks into the guest and types")
			if c, err := chromedp.Run(bctx, chromedp.Evaluate[[]float64](`(() => { const r = document.getElementById("vnc").getBoundingClientRect(); return [r.left + r.width / 2, r.top + r.height / 2] })()`)); err == nil && len(c) == 2 {
				do("click desktop", chromedp.MouseClickXY(c[0], c[1]))
				wait(time.Second)
				// one key at a time, at typing speed, so the guest's echo is visible
				for _, r := range *typeText {
					do("type", chromedp.KeyEvent(string(r)))
					wait(120 * time.Millisecond)
				}
			} else {
				log.Printf("desktop position: %v", err)
			}
		}
		wait(12 * time.Second)
	}
	caption(fmt.Sprintf("3. Activity fills in live as the guest agent reports (%d× speed)", *speed))
	do("activity", tab("activity"))
	lapse.Store(int64(*speed))
	for y := 0; time.Now().Before(end); y = (y + 450) % 1800 {
		scroll(y)
		wait(6 * time.Second)
	}
	lapse.Store(1)
	scroll(0)

	caption("4. The verdict, with the ATT&CK techniques that produced it")
	wait(6 * time.Second)
	caption("5. Process tree: what the sample started")
	do("tree", tab("tree"))
	wait(6 * time.Second)
	caption("6. ATT&CK: techniques by tactic; each one opens its events")
	do("matrix", tab("matrix"))
	wait(4 * time.Second)
	js(`document.querySelector("#tab-matrix button.tech")?.click()`)
	wait(5 * time.Second)
	js(`document.getElementById("modal-close")?.click()`)
	caption("7. IOCs: hashes, IPs, domains, URLs, ready to copy or defang")
	do("iocs", tab("iocs"))
	wait(5 * time.Second)
	js(`(() => { const d = [...document.querySelectorAll("#tab-iocs input[type=checkbox]")][0]; d && d.click() })()`)
	wait(4 * time.Second)
	caption("8. Every card has details: here, a memory dump or the submitted file")
	do("activity", tab("activity"))
	wait(2 * time.Second)
	js(`(() => { for (const t of ["Process memory dump", "Submitted file"]) for (const a of document.querySelectorAll("article.card"))
	  if (a.querySelector(".meta b")?.textContent === t) { a.scrollIntoView({block: "center"}); a.querySelector(".btns button").click(); return } })()`)
	wait(7 * time.Second)
	js(`document.getElementById("modal-close")?.click()`)
	scroll(0)
	caption("Export: HTML report, JSON, PCAP, STIX 2.1, MISP")
	wait(5 * time.Second)

	close(stop)
	wg.Wait()
	log.Printf("%d frames", n.Load())
	ff := exec.Command("ffmpeg", "-y", "-loglevel", "error", "-framerate", strconv.Itoa(*fps),
		"-i", filepath.Join(frames, "%06d.jpg"), "-vf", "scale=1280:-2", "-c:v", "libx264",
		"-preset", "slow", "-crf", "28", "-pix_fmt", "yuv420p", "-movflags", "+faststart", *out)
	ff.Stdout, ff.Stderr = os.Stdout, os.Stderr
	if err := ff.Run(); err != nil {
		log.Fatalf("ffmpeg: %v", err)
	}
	log.Printf("wrote %s", *out)
}
