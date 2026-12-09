 SECTION code,code
 ORG $1000
fixture_entry:
 lea records(pc),a0
 lea candidate(pc),a1
 movea.l $102A.w,a2
 move.w (a0),d0
 bsr.w helper
 move.w 2(a2),d2
 rts
helper:
 move.w 2(a0),d1
 rts
records:
 dc.w $1111,$2222,$3333,$4444
candidate:
 moveq #9,d0
 rts
receiver:
 dc.l records
