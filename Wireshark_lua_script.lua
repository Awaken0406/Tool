local message_id = require "message_id"
-- 自定义协议：Proto构造函数有两个参数：名称和描述
senge_protocol = Proto("senge",  "senge Message")
-- 添加一个字段，用于在数据树中显示
message_length = ProtoField.int32("senge.message_length", "PB-Message-Length", base.DEC)
senge_protocol.fields = {message_length}



local function MatchedProtoType(msgID)
    print("msgID: " .. msgID)
    local msgName = message_id.proto_game_message[ msgID ] or "UnknownMessage"
    return "proto."..msgName
end
   


senge_protocol.dissector = function(buffer, pinfo, tree)
    -- 消息长度为0，直接返回
       local length = buffer:len();
       if length == 0 then return end;
    
       -- 添加子树，显示为senge Message Data
       local subtree = tree:add(senge_protocol, buffer(),"senge Message Data"); 
       subtree:add("All Len", length)
       local offset = 0
       local packet_count = 0
       while offset < length do
            if length - offset < 6  then    
                break
            end
            packet_count = packet_count + 1
            subtree:add("packet_count", packet_count)
            subtree:add("offset", offset)
                -- 消息树中添加PB-Message-Length信息
            local msgLen = buffer(offset, 2):uint() - 4
            local msgID = buffer(offset+2,4):uint()
            subtree:add(message_length, msgLen)
            subtree:add(buffer(offset+2, 4),"msgID: " .. msgID)

            --subtree:add("Protobuf raw data (hex): ", buffer(offset+6, msgLen):bytes():tohex())
            if length - offset < 6 + msgLen then
                break
            end
            
            -- 调用wireshark内置的protobuf解析器
            local messageName = MatchedProtoType(msgID);
            subtree:add("messageName: " , messageName)
            pinfo.private["pb_msg_type"] = "message,".. messageName
            local protobuf_dissector = Dissector.get("protobuf");
            pcall(Dissector.call, protobuf_dissector, buffer(offset+6, msgLen):tvb(), pinfo, subtree)
            offset = offset + msgLen + 6
       end

end



--注册协议到指定的端口
local tcp_port = DissectorTable.get("tcp.port"):add(9999, senge_protocol)
