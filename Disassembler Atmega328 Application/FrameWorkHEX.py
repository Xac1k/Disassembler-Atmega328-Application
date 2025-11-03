import FrameWorkDEC as fdec
import FrameWorkBIN as fbin

def NOT(hex_code):
    return fbin.BIN_TO_HEX(fbin.NOT(fbin.HEX_TO_BIN(hex_code)))

def add(hex_code_user, hex_code_adding):
    dec_code_user = fdec.HEX_TO_DEC(hex_code_user)
    dec_code_adding = fdec.HEX_TO_DEC(hex_code_adding)
    hex_result = fdec.DEC_TO_HEX(dec_code_adding+dec_code_user)
    return hex_result