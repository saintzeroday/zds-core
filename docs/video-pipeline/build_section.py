#!/usr/bin/env python3
# build_section.py — render one how-to section from a spec in specs.py.
# Locked recipe: Ryan voice @0.90, static slides + soft fades, a moving pointer,
# per-sentence subtitles (per-sentence audio = exact sync), loudnorm'd audio.
#
#   python3 build_section.py <section-name>      # one
#   python3 build_section.py all                 # every section in specs.py
import os, sys, subprocess, textwrap, importlib

WORK = os.path.expanduser("~/zds-videos")
FONT = "/usr/share/fonts/liberation-sans-fonts/LiberationSans-Bold.ttf"
PIPER = os.path.expanduser("~/piper-tts/piper")
MODEL = f"{WORK}/voices/ryan.onnx"
BG = "0x0f0f12"; FPS = 30; FADE = 0.4; TITLE_DUR = 2.6
CUR = f"{WORK}/cursor.png"

def run(cmd): subprocess.run(cmd, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
def dur_of(p):
    return float(subprocess.run(["ffprobe","-v","error","-show_entries","format=duration","-of","csv=p=0",p],
                                capture_output=True,text=True).stdout.strip())

def build(name, title_img, beats):
    tmp = f"{WORK}/segtmp/{name}"; os.makedirs(f"{tmp}/aud", exist_ok=True); os.makedirs(f"{tmp}/sub", exist_ok=True)
    wavs=[]; beat_meta=[]; si=0
    for (img,cur,sents) in beats:
        cues=[]
        for s in sents:
            wav=f"{tmp}/aud/s{si:02d}.wav"
            p=subprocess.Popen([PIPER,"-m",MODEL,"--length_scale","0.90","--sentence_silence","0.28",
                                "--output_file",wav],stdin=subprocess.PIPE,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
            p.communicate(s.encode()); d=dur_of(wav); wavs.append(wav)
            sub=f"{tmp}/sub/s{si:02d}.txt"; open(sub,"w").write("\n".join(textwrap.wrap(s,46)))
            cues.append((sub,d)); si+=1
        beat_meta.append((img,cur,cues))

    clips=[]
    for bi,(img,cur,cues) in enumerate(beat_meta):
        bdur=sum(d for _,d in cues); fo=max(bdur-FADE,0)
        base=(f"scale=1366:768:force_original_aspect_ratio=increase,crop=1366:768,"
              f"fade=t=in:st=0:d={FADE},fade=t=out:st={fo:.2f}:d={FADE}")
        t0=0.0; dt=[]
        for sub,d in cues:
            dt.append(f"drawtext=textfile='{sub}':fontfile={FONT}:fontsize=30:fontcolor=white:"
                      f"x=(w-text_w)/2:y=h-118:box=1:boxcolor={BG}@0.72:boxborderw=18:line_spacing=8:"
                      f"enable='between(t,{t0:.2f},{t0+d:.2f})'"); t0+=d
        vf=base+","+",".join(dt)+",format=yuv420p"
        out=f"{tmp}/beat{bi:02d}.mp4"
        if cur:
            x0,y0,x1,y1=cur
            ox=f"{x0}+({x1-x0})*t/{bdur:.2f}"; oy=f"{y0}+({y1-y0})*t/{bdur:.2f}"
            fc=f"[0:v]{vf}[bg];[1:v]format=rgba[c];[bg][c]overlay=x='{ox}':y='{oy}':shortest=1[v]"
            run(["ffmpeg","-nostdin","-y","-loop","1","-framerate",str(FPS),"-t",f"{bdur:.2f}","-i",img,
                 "-loop","1","-t",f"{bdur:.2f}","-i",CUR,"-filter_complex",fc,"-map","[v]",
                 "-c:v","libx264","-preset","medium","-crf","20","-pix_fmt","yuv420p","-r",str(FPS),
                 "-video_track_timescale","30000",out])
        else:
            run(["ffmpeg","-nostdin","-y","-loop","1","-framerate",str(FPS),"-t",f"{bdur:.2f}","-i",img,"-vf",vf,
                 "-c:v","libx264","-preset","medium","-crf","20","-pix_fmt","yuv420p","-r",str(FPS),
                 "-video_track_timescale","30000",out])
        clips.append(out)

    title=f"{tmp}/title.mp4"
    run(["ffmpeg","-nostdin","-y","-loop","1","-framerate",str(FPS),"-t",f"{TITLE_DUR}","-i",title_img,
         "-vf",f"scale=1366:768,fade=t=in:st=0:d={FADE},fade=t=out:st={TITLE_DUR-FADE}:d={FADE},format=yuv420p",
         "-c:v","libx264","-preset","medium","-crf","20","-pix_fmt","yuv420p","-r",str(FPS),
         "-video_track_timescale","30000",title])

    with open(f"{tmp}/vlist.txt","w") as f:
        f.write(f"file '{title}'\n"); [f.write(f"file '{c}'\n") for c in clips]
    with open(f"{tmp}/alist.txt","w") as f:
        [f.write(f"file '{w}'\n") for w in wavs]
    run(["ffmpeg","-nostdin","-y","-f","concat","-safe","0","-i",f"{tmp}/vlist.txt","-c","copy",f"{tmp}/video.mp4"])
    run(["ffmpeg","-nostdin","-y","-f","concat","-safe","0","-i",f"{tmp}/alist.txt","-c","copy",f"{tmp}/narr.wav"])
    delay=int(TITLE_DUR*1000); out=f"{WORK}/out/{name}.mp4"
    run(["ffmpeg","-nostdin","-y","-i",f"{tmp}/video.mp4","-i",f"{tmp}/narr.wav",
         "-filter_complex",f"[1:a]aresample=48000,loudnorm=I=-16:TP=-1.5:LRA=11,adelay={delay}|{delay},apad[a]",
         "-map","0:v","-map","[a]","-c:v","copy","-c:a","aac","-b:a","192k","-ar","48000","-shortest",out])
    print(f"==> {name}.mp4  {dur_of(out):.1f}s")

if __name__=="__main__":
    specs=importlib.import_module("specs")
    which=sys.argv[1] if len(sys.argv)>1 else "all"
    names=list(specs.SECTIONS) if which=="all" else [which]
    for n in names:
        sec=specs.SECTIONS[n]; print(f"building {n} ...")
        # resolve relative paths under WORK
        def rp(p): return p if p.startswith("/") else f"{WORK}/{p}"
        beats=[(rp(i), c, s) for (i,c,s) in sec["beats"]]
        build(n, rp(sec["title"]), beats)
