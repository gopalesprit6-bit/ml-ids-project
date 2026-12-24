# Bhai, tumhara project poora taiyaar hai

## Kya ban gaya hai
- Asal CICIDS2017 data par chalta hua poora system: data safai, chaaro
  models ki race, jeetne wala model (XGBoost), halka-model test,
  unseen-attack test, SHAP wali wajah har alert ke saath, aur dashboard.
- Research paper ka draft bhi taiyaar hai, asal numbers ke saath.
- Sab kuch tumhari awaaz me likha hai - "I built...", "my model..." -
  kahin "the student" nahi hai.

## Asal results (jhooth bilkul nahi)
- XGBoost: 99.76% accuracy, attack recall 99.95%, jhootha alarm sirf 0.14%.
- Halka model: 15 features par bhi accuracy 98.73% bachi.
- Unseen attack: classifier akela naya attack lagbhag pakad hi nahi paya
  (Bot 0%, PortScan 0.5%). Isiliye dusra chaukidaar lagaya hai - anomaly
  guard, jo sirf normal traffic seekhta hai. Dono milkar Bot 2.1% aur
  PortScan 1.5% pakadte hain, jhootha alarm 0.14% se badh kar 1.04% ho
  gaya. Sach ye hai ki guard madad karta hai, jaadu nahi - Bot traffic
  normal jaisa hi dikhta hai. Ye sab paper me saaf likha hai.

## Demo kaise dikhana hai
1. VS Code me project folder kholo.
2. Terminal me: `.venv\Scripts\streamlit run app.py`
3. Browser me dashboard khulega - "Replay my held-out test flows" chuno,
   stage 1 ke known-attack alerts, stage 2 ke suspicious (possible unseen) alerts aur unki wajah dikhenge.

## PC par setup
- `setup_pc.ps1` ek baar chalana hai - Python, Git, VS Code check karke
  jo missing hai wo install kar dega, fir libraries laga dega.
- Data download karna ho to: `.venv\Scripts\python src\download_data.py`

## Ab kya bacha hai (bas itna)
1. Younis sir ka jawab (mail ja chuka hai).
2. 29 December se pehle CUIMS par proposal submit karna.
3. GitHub par push - repo ka naam aur public/private tum bata do, fir
   push ho jayega. Sab kuch push-ready hai, pehla commit bhi ho gaya hai.

Padhai aur exam par dhyaan do bhai - project ka kaam khatm hai.

## Live app aur seekhne wala mode (naya)
- Desktop app hai, 1.1.1.1 jaisa: `Run_Live_IDS.bat` kholo, UAC par Yes,
  **Connect** dabao - hamesha on, live flow table me dikhte rahenge,
  **Disconnect** dabao to band. "Start with Windows" tick bhi hai.
- Pehle Connect par dusra chaukidaar **khud seekhne ke mode** me chala
  jata hai: app me dikhega "Learning your normal traffic: X/2000 flows".
  Pehla chaukidaar us dauraan bhi jaane-pehchane attack pakadta rahega,
  sirf "suspicious" wale alarm seekhne tak chup rahenge.
- 2,000 normal flow seekh lene par (ya 6 ghante connected rehne par,
  kam se kam 500 flow ke saath) dusra chaukidaar khud taiyaar hokar
  poori raksha par aa jayega - kuch dabana nahi padega. Agli baar
  Connect par wo seekha hua normal khud load ho jayega.
- Normal badal jaye ya shak ho to **"Relearn normal traffic"** button
  dabao, seekhna dobara shuru ho jayega.
- Imaandaar seema: seekhna pehle chaukidaar par bharosa karta hai. Seekhne
  ke dauraan koi bilkul naya attack normal samajh kar seekh liya jaye to
  baseline bigad sakta hai - isiliye Relearn button hai.

## Unseen attack sudhaar aur IPv6 (naya)
- Unseen attack matlab naya attack jo training me kabhi nahi dekha:
  zero-day, nayi malware C2 (Bot jaisi), naye scan pattern, polymorphic
  malware, aur AI se bane naye variant. Poori vyakhya
  `docs/UNSEEN_ATTACKS.md` me hai.
- Bahut kuch aazmaya: doosre anomaly detector, shortcut feature hatana,
  binary classifier - kuch purane guard se behtar nahi nikla. Jo kaam
  kiya wo hai classifier ki apni **uncertainty (entropy)**: naya attack
  kisi class me saaf nahi baithta, to uski probability phail jati hai.
  Naap kar: entropy akela Bot **10.9%** aur PortScan **3.1%** pakadta
  hai lagbhag 1% jhoothe alarm par (purana system 2.1% / 1.5%). Dono
  score milkar Bot **12.9%**, PortScan **3.7%**, jhootha alarm lagbhag
  2%. Sach ye bhi hai ki ab bhi zyadaatar naya Bot choot jata hai.
- **IPv6 bhi chal gaya**: live app ab IPv4 ke saath IPv6 packet bhi
  pakadta hai, flow banata hai aur dono chaukidaar se judge karwata
  hai. Windows par dusra raw socket khulta hai; network me IPv6 na ho
  to IPv4 chalta rehta hai.
