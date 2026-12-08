 SECTION code,code
 ORG $1000
fixture_entry:
 move.w 2(a0),d0
 move.w 2(a0),d1
 rts
