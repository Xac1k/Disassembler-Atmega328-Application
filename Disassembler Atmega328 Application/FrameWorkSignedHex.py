import FrameWorkBIN as fbin
import FrameWorkHEX as fhex
import FrameWorkDEC as fdec

def SIGNED_HEX_TO_DEC(hex_code):
    hex_code = hex_code[::-1][0:2][::-1]
    if len(hex_code) == 2:
        if hex_code[0] == 'F' or hex_code[0] == 'E' or hex_code[0] == 'D' or hex_code[0] == 'C' or hex_code[0] == 'B' or hex_code[0] == 'A' or hex_code[0] == '9' or hex_code[0] == '8':
            return f'-{fdec.HEX_TO_DEC(fhex.add(fhex.NOT(hex_code),  '1'))}'
    return fdec.HEX_TO_DEC(hex_code)