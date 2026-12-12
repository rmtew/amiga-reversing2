 SECTION code,code
 ORG $1000
entry:
 lea root_a(pc),a0
 lea root_b(pc),a1
 rts
root_a:
 moveq #1,d0
 bsr.w shared
 rts
root_b:
 moveq #2,d1
 bsr.w shared
 rts
shared:
 lea payload(pc),a2
 move.w (a2),d2
 rts
payload:
 dc.w $1111,$2222
