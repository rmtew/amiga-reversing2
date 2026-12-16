 SECTION code,code
 ORG $1000
entry:
 lea values(pc),a0
 move.w (a0),d0
 lea message(pc),a1
 rts
values:
 dc.w $1111,$2222,$3333,$4444
message:
 dc.b "OK",0,0
